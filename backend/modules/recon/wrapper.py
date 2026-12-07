"""Programmatic, async wrapper around subdork.py (imported, never shelled out)."""
import asyncio

from . import dorks as _dorks
from . import subdork
from ._compat import OutOfScope, ensure_in_scope, in_scope  # noqa: F401  (re-exported)

RESOLVE_THREADS = 30


def _source_names(sources):
    if not sources:
        return list(subdork.SOURCES)
    names = [s.strip().lower() for s in sources if s and s.strip()]
    unknown = [n for n in names if n not in subdork.SOURCES]
    if unknown:
        raise ValueError(f"unknown sources: {', '.join(unknown)}; valid: {', '.join(subdork.SOURCES)}")
    return names


def clean_domain(domain):
    try:
        return subdork.normalize_domain(domain)
    except ValueError:
        raise ValueError(f"invalid domain: {domain!r}") from None


async def enumerate_subdomains(domain: str, *, sources: list[str] | None = None,
                               brute: bool = False, resolve: bool = True,
                               timeout: int = 30) -> dict:
    """Passive (and optionally DNS brute-force) subdomain enumeration.

    Raises ValueError for a bad domain/source and OutOfScope if the domain is
    not in scope. Resolved IPs outside the scope stay in the result, flagged
    ``in_scope: false`` in ``ip_details`` and listed in ``out_of_scope_ips``.
    """
    domain = clean_domain(domain)
    names = _source_names(sources)
    ensure_in_scope(host=domain)

    found = await asyncio.to_thread(subdork.gather_passive, domain, names, timeout)

    wildcard = []
    if brute:
        wild = await asyncio.to_thread(subdork.wildcard_ips, domain)
        wildcard = sorted(wild)
        candidates = [f"{w}.{domain}" for w in subdork.WORDLIST]
        hits = await asyncio.to_thread(subdork.resolve_many, candidates, RESOLVE_THREADS)
        for host, ips in hits.items():
            if ips and not (wild and set(ips) <= wild):
                found.setdefault(host, set()).add("brute")

    ips = {}
    if resolve and found:
        ips = await asyncio.to_thread(subdork.resolve_many, sorted(found), RESOLVE_THREADS)

    verdicts = {}  # one scope check per distinct IP
    rows = []
    for host in sorted(found, key=lambda h: h.split(".")[::-1]):
        details = []
        for ip in ips.get(host) or []:
            if ip not in verdicts:
                verdicts[ip] = in_scope(host=ip)
            details.append({"ip": ip, "in_scope": verdicts[ip]})
        rows.append({
            "host": host,
            "ips": [d["ip"] for d in details],
            "sources": sorted(found[host]),
            "ip_details": details,
        })

    return {
        "domain": domain,
        "subdomains": rows,
        "count": len(rows),
        "sources_queried": names,
        "resolved": bool(resolve),
        "brute": bool(brute),
        "wildcard_ips": wildcard,
        "out_of_scope_ips": sorted(ip for ip, ok in verdicts.items() if not ok),
    }


async def build_dorks_for(domain: str, engine="both", categories=None, custom=None) -> list[dict]:
    """Google/Bing dork URLs for a domain. Only builds URLs - nothing is fetched."""
    domain = clean_domain(domain)
    _dorks.validate(engine, categories)
    ensure_in_scope(host=domain)
    return subdork.build_dorks(domain, engine=engine, categories=categories or None,
                               custom=custom or None)
