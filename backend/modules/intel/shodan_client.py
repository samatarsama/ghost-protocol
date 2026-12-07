"""Shodan REST client on plain httpx (no `shodan` package).

The API key is read from SHODAN_API_KEY at call time; without it every call
raises ShodanUnavailable. The key travels as the `key` query parameter, so it
is scrubbed from every error message this module produces.
"""
import asyncio
import ipaddress
import os

import httpx

from ..recon._compat import OutOfScope, ensure_in_scope, in_scope  # noqa: F401

BASE_URL = "https://api.shodan.io"
RETRIES_429 = 2
BACKOFF_429 = 1.0
TIMEOUT = 30.0
BANNER_MAX = 300

_transport = None  # tests set this to an httpx.MockTransport


class ShodanUnavailable(RuntimeError):
    """No API key configured."""


class ShodanError(RuntimeError):
    """Shodan answered with a non-2xx status (status 0 = no HTTP answer at all)."""

    def __init__(self, status, body_snippet=""):
        self.status = status
        self.body = body_snippet
        what = f"HTTP {status}" if status else "request failed"
        super().__init__(f"Shodan {what}: {body_snippet}" if body_snippet else f"Shodan {what}")


def api_key():
    key = os.environ.get("SHODAN_API_KEY", "").strip()
    if not key:
        raise ShodanUnavailable("set SHODAN_API_KEY")
    return key


def is_configured():
    return bool(os.environ.get("SHODAN_API_KEY", "").strip())


def _snippet(resp, key):
    try:
        data = resp.json()
        text = data["error"] if isinstance(data, dict) and data.get("error") else resp.text
    except ValueError:
        text = resp.text
    text = " ".join(str(text).split()).replace(key, "***")
    return text[:200]


def _valid_ip(ip):
    try:
        return str(ipaddress.ip_address(str(ip).strip()))
    except ValueError:
        raise ValueError(f"not an IP address: {ip!r}") from None


async def _get(path, params=None):
    key = api_key()
    query = dict(params or {})
    query["key"] = key
    kwargs = {"base_url": BASE_URL, "timeout": TIMEOUT}
    if _transport is not None:
        kwargs["transport"] = _transport
    async with httpx.AsyncClient(**kwargs) as client:
        for attempt in range(RETRIES_429 + 1):
            try:
                resp = await client.get(path, params=query)
            except httpx.HTTPError as e:
                detail = (str(e) or e.__class__.__name__).replace(key, "***")
                raise ShodanError(0, f"{e.__class__.__name__}: {detail}"[:200]) from None
            if resp.status_code == 429 and attempt < RETRIES_429:
                await asyncio.sleep(BACKOFF_429)
                continue
            break
    if not resp.is_success:
        raise ShodanError(resp.status_code, _snippet(resp, key))
    try:
        return resp.json()
    except ValueError:
        raise ShodanError(resp.status_code, "response was not JSON") from None


def _banner(text):
    text = (text or "").strip()
    return text if len(text) <= BANNER_MAX else text[:BANNER_MAX] + "..."


def _service(entry):
    vulns = entry.get("vulns") or {}
    return {
        "port": entry.get("port"),
        "transport": entry.get("transport") or "tcp",
        "product": entry.get("product"),
        "version": entry.get("version"),
        "module": (entry.get("_shodan") or {}).get("module"),
        "hostnames": entry.get("hostnames") or [],
        "banner": _banner(entry.get("data")),
        "timestamp": entry.get("timestamp"),
        "vulns": sorted(vulns),
    }


def parse_host(raw):
    """Reduce a /shodan/host/{ip} answer to the fields the suite uses."""
    services = [_service(e) for e in raw.get("data") or [] if isinstance(e, dict)]
    details = {}
    for entry in raw.get("data") or []:
        if not isinstance(entry, dict) or not isinstance(entry.get("vulns"), dict):
            continue
        for cve, info in entry["vulns"].items():
            info = info if isinstance(info, dict) else {}
            d = details.setdefault(cve, {"cvss": info.get("cvss"), "summary": info.get("summary"),
                                         "verified": bool(info.get("verified")), "ports": []})
            d["verified"] = d["verified"] or bool(info.get("verified"))
            if entry.get("port") is not None and entry["port"] not in d["ports"]:
                d["ports"].append(entry["port"])
    top = raw.get("vulns") or []
    vulns = sorted(set(top if isinstance(top, list) else list(top)) | set(details))
    ports = sorted(set(raw.get("ports") or []) | {s["port"] for s in services if s["port"] is not None})
    return {
        "ip": raw.get("ip_str"),
        "ports": ports,
        "hostnames": raw.get("hostnames") or [],
        "domains": raw.get("domains") or [],
        "vulns": vulns,
        "vuln_details": details,
        "org": raw.get("org"),
        "isp": raw.get("isp"),
        "asn": raw.get("asn"),
        "os": raw.get("os"),
        "tags": raw.get("tags") or [],
        "country": raw.get("country_name"),
        "last_update": raw.get("last_update"),
        "services": services,
    }


async def host(ip) -> dict:
    """GET /shodan/host/{ip}. The IP must be in scope."""
    ip = _valid_ip(ip)
    api_key()
    ensure_in_scope(host=ip)
    data = parse_host(await _get(f"/shodan/host/{ip}"))
    data["ip"] = data["ip"] or ip
    return data


async def search(query, page=1) -> dict:
    """GET /shodan/host/search. Matches are not scope-filtered, only flagged `in_scope`."""
    query = (query or "").strip()
    if not query:
        raise ValueError("empty Shodan query")
    raw = await _get("/shodan/host/search", {"query": query, "page": int(page)})
    verdicts = {}
    matches = []
    for m in raw.get("matches") or []:
        ip = m.get("ip_str")
        if ip not in verdicts:
            verdicts[ip] = bool(ip) and in_scope(host=ip)
        matches.append({
            "ip": ip,
            "port": m.get("port"),
            "transport": m.get("transport") or "tcp",
            "org": m.get("org"),
            "hostnames": m.get("hostnames") or [],
            "product": m.get("product"),
            "version": m.get("version"),
            "os": m.get("os"),
            "country": (m.get("location") or {}).get("country_name"),
            "banner": _banner(m.get("data")),
            "vulns": sorted(m.get("vulns") or []),
            "timestamp": m.get("timestamp"),
            "in_scope": verdicts[ip],
        })
    return {"query": query, "page": int(page), "total": raw.get("total", len(matches)),
            "matches": matches}


async def dns_resolve(hostnames: list[str]) -> dict:
    """GET /dns/resolve -> {hostname: ip-or-None}."""
    names = [h.strip() for h in hostnames or [] if h and h.strip()]
    if not names:
        api_key()
        return {}
    return await _get("/dns/resolve", {"hostnames": ",".join(names)})


async def dns_reverse(ips: list[str]) -> dict:
    """GET /dns/reverse -> {ip: [hostnames]}. Every IP must be in scope."""
    addrs = [_valid_ip(ip) for ip in ips or []]
    api_key()
    for ip in addrs:
        ensure_in_scope(host=ip)
    if not addrs:
        return {}
    return await _get("/dns/reverse", {"ips": ",".join(addrs)})


async def ports() -> list[int]:
    """GET /shodan/ports - the ports Shodan's crawlers look at."""
    return list(await _get("/shodan/ports"))


async def api_info() -> dict:
    """GET /api-info - plan and remaining credits."""
    return await _get("/api-info")
