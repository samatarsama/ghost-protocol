"""Async, polite, scope-enforced, READ-ONLY crawler.

What this module does:   plain ``GET`` requests for pages, robots.txt and sitemaps.
What it never does:      POST/PUT/DELETE, form submission, authentication
                         attempts, cookie replay, payload injection, parameter
                         tampering. There is no code path here that builds a
                         request body or adds caller-supplied parameters.

Safety properties, all enforced in this file:
  * every URL (seed, link, redirect target, sitemap entry, robots.txt itself)
    passes ``check_scope`` before a request is made; redirects are never
    followed automatically, the Location is re-checked like any other link;
  * a per-host rate limit (default one request per second) that a larger
    robots.txt ``Crawl-delay`` overrides;
  * robots.txt is honoured unless the caller explicitly passes
    ``respect_robots=False``;
  * loopback ports that commonly belong to admin interfaces are refused unless
    the scope names that port explicitly (not merely through a port range);
  * hard caps on pages, depth, pages per host, body size and total run time.

Fetched content is UNTRUSTED DATA. It is parsed as data and stored; nothing in
it is ever executed or treated as an instruction.
"""
from __future__ import annotations

import asyncio
import gzip
import importlib
import inspect
import io
import ipaddress
import logging
import re
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import httpx

from . import robots as robots_mod
from .store import Store, now_iso

logger = logging.getLogger("recon_suite.search.crawler")

DEFAULT_USER_AGENT = "ReconSuite/1.0 (+authorized security research)"
DEFAULT_CONTENT_TYPES = ["text/html", "application/pdf", "application/json", "text/plain"]
DEFAULT_TOTAL_TIMEOUT = 600.0          # 10 minutes per crawl job
MAX_BODY_BYTES = 5 * 1024 * 1024
MAX_URL_LENGTH = 2000
MAX_RETRIES = 3
MAX_SITEMAPS_PER_ORIGIN = 5
MAX_ERRORS_KEPT = 200

# Loopback ports that usually front an admin / control-plane interface. A crawl
# of 127.0.0.1 only touches these when the scope lists the port by itself (as a
# single port or inside a url prefix), never through a broad range like
# "8000-9100".
ADMIN_LOOPBACK_PORTS = frozenset({
    2375, 2376,          # Docker API
    2379, 2380,          # etcd
    3000,                # Grafana and friends
    4040,                # Spark UI
    4848,                # GlassFish admin
    5601,                # Kibana
    5984,                # CouchDB
    6443, 8001, 10250,   # Kubernetes API / proxy / kubelet
    7001,                # WebLogic console
    8080, 8081, 8443,    # generic admin consoles (Jenkins, Tomcat manager, ...)
    8161,                # ActiveMQ console
    8200,                # Vault
    8500,                # Consul
    8888,                # Jupyter
    9000,                # Portainer / SonarQube
    9090,                # Prometheus / Cockpit
    9200,                # Elasticsearch
    9443,                # Portainer TLS
    15672,               # RabbitMQ management
})

_TRACKING_PARAMS = re.compile(r"^(utm_[a-z]+|gclid|fbclid|mc_cid|mc_eid)$", re.I)
_SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu", "mil", "or", "ne", "go"}

# Hosts with a crawl in flight (read by overview.py for the analysis queue).
ACTIVE_HOSTS: Dict[str, int] = {}


class OutOfScope(PermissionError):
    """The URL is not covered by the loaded scope (or no scope is loaded)."""


# ---------------------------------------------------------------------------
# URL helpers
# ---------------------------------------------------------------------------
def canonicalize_url(url: str, base: Optional[str] = None) -> Optional[str]:
    """Canonical form used for de-duplication, or None if not crawlable.

    Lower-cases scheme and host, drops fragments, default ports and tracking
    parameters, sorts query parameters, resolves dot segments, and rejects
    non-http(s) schemes and URLs carrying credentials.
    """
    if not url or not isinstance(url, str):
        return None
    url = url.strip()
    try:
        if base:
            url = urljoin(base, url)
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https") or not parts.hostname:
            return None
        if parts.username is not None or parts.password is not None:
            return None
        port = parts.port
    except ValueError:
        return None
    host = parts.hostname.lower().rstrip(".")
    if not host or any(c in host for c in " \\@"):
        return None
    if ":" in host:                      # IPv6 literal
        netloc = f"[{host}]"
    else:
        netloc = host
    if port is not None and port != (443 if scheme == "https" else 80):
        netloc += f":{port}"
    # urljoin already collapsed dot segments for relative refs; do it for absolute ones.
    path = urlsplit(urljoin(f"{scheme}://{netloc}/", parts.path or "/")).path or "/"
    pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
             if not _TRACKING_PARAMS.match(k)]
    query = urlencode(sorted(pairs))
    out = urlunsplit((scheme, netloc, path, query, ""))
    return out if len(out) <= MAX_URL_LENGTH else None


def url_host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def url_port(url: str) -> int:
    parts = urlsplit(url)
    return parts.port or (443 if parts.scheme == "https" else 80)


def registrable_domain(host: str) -> str:
    """Naive eTLD+1 (no public-suffix list): ``a.b.example.co.uk`` -> ``example.co.uk``."""
    host = (host or "").lower().strip(".")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _is_loopback(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Scope
# ---------------------------------------------------------------------------
def _scope_module():
    """The same ``scope`` module object the app uses (``scope`` or ``backend.scope``)."""
    for name in ("scope", "backend.scope"):
        mod = sys.modules.get(name)
        if mod is not None and hasattr(mod, "require_in_scope"):
            return mod
    for name in ("scope", "backend.scope"):
        try:
            mod = importlib.import_module(name)
        except ImportError:
            continue
        if hasattr(mod, "require_in_scope"):
            return mod
    return None


def current_scope():
    mod = _scope_module()
    return None if mod is None else mod.get_current_scope()


def _port_explicit(scope, host: str, port: int) -> bool:
    for p in getattr(scope, "ports", None) or []:
        if isinstance(p, int) and p == port:
            return True
        if isinstance(p, str) and p.strip().isdigit() and int(p) == port:
            return True
    shown = f"[{host}]" if ":" in host else host
    needle = f"://{shown}:{port}"
    for prefix in getattr(scope, "url_prefixes", None) or []:
        idx = str(prefix).find(needle)
        if idx != -1:
            rest = str(prefix)[idx + len(needle):]
            if rest == "" or rest[0] == "/":
                return True
    return False


def check_scope(scope, url: str) -> str:
    """Return the canonical URL if it is in scope, else raise OutOfScope.

    Checks, in order: URL is well-formed http(s); host is in scope; the URL
    matches an authorised prefix; the port is in scope (always for loopback,
    and whenever the scope lists ports); loopback admin ports need an explicit
    listing. Any error from the scope backend counts as a refusal.
    """
    canonical = canonicalize_url(url)
    if canonical is None:
        raise OutOfScope(f"URL {url!r} is not a crawlable http(s) URL.")
    mod = _scope_module()
    if mod is None:
        raise OutOfScope("Scope module unavailable; refusing to crawl.")
    host, port = url_host(canonical), url_port(canonical)
    try:
        mod.require_in_scope(scope, host=host, url=canonical)
        loopback = _is_loopback(host)
        if loopback or getattr(scope, "ports", None):
            mod.require_in_scope(scope, port=port)
    except Exception as exc:  # noqa: BLE001 - fail closed on anything
        raise OutOfScope(str(exc) or f"{canonical} is out of scope") from exc
    if loopback and port in ADMIN_LOOPBACK_PORTS and not _port_explicit(scope, host, port):
        raise OutOfScope(
            f"Loopback port {port} commonly hosts an admin interface; it must be "
            f"listed explicitly in the scope (a port range is not enough).")
    return canonical


def in_scope(scope, url: str) -> bool:
    try:
        check_scope(scope, url)
    except OutOfScope:
        return False
    return True


# ---------------------------------------------------------------------------
# Response capture
# ---------------------------------------------------------------------------
SAFE_HEADERS = (
    "server", "content-type", "content-length", "content-language", "content-encoding",
    "last-modified", "etag", "cache-control", "expires", "location", "via",
    "x-powered-by", "x-generator", "x-aspnet-version", "x-aspnetmvc-version",
    "x-frame-options", "x-content-type-options", "x-xss-protection", "x-robots-tag",
    "strict-transport-security", "content-security-policy",
    "content-security-policy-report-only", "referrer-policy", "permissions-policy",
    "cross-origin-opener-policy", "cross-origin-resource-policy",
    "access-control-allow-origin", "access-control-allow-credentials",
    "www-authenticate", "retry-after", "allow",
)
_COOKIE_FLAGS = ("secure", "httponly", "samesite", "path", "domain", "partitioned")


def filter_headers(headers: Any, set_cookies: Optional[List[str]] = None) -> dict:
    """Keep an allow-list of response headers. Cookie VALUES are never stored:
    for each Set-Cookie only the cookie name and its attribute flags survive."""
    out: Dict[str, Any] = {}
    for name in SAFE_HEADERS:
        value = headers.get(name)
        if value:
            out[name] = str(value)[:1000]
    cookies = []
    for raw in set_cookies or []:
        first, *attrs = raw.split(";")
        name = first.split("=", 1)[0].strip()[:100]
        flags = []
        for attr in attrs:
            key, _, val = attr.strip().partition("=")
            if key.lower() in _COOKIE_FLAGS:
                flags.append(key if key.lower() in ("secure", "httponly", "partitioned")
                             else f"{key}={val}"[:120])
        if name:
            cookies.append({"name": name, "flags": flags})
    if cookies:
        out["set-cookie"] = cookies[:30]
    return out


@dataclass
class FetchedResponse:
    url: str
    status_code: int
    headers: dict                    # already filtered (safe to store)
    content_type: str = ""           # bare mime type, lower-case
    charset: Optional[str] = None
    body: bytes = b""
    body_size: int = 0
    body_fetched: bool = False       # False: content type not wanted, body never read
    truncated: bool = False
    location: Optional[str] = None   # absolute redirect target, if any


def _mime(content_type: str) -> str:
    return (content_type or "").split(";", 1)[0].strip().lower()


# ---------------------------------------------------------------------------
# Crawl
# ---------------------------------------------------------------------------
@dataclass
class _HostState:
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    next_time: float = 0.0
    delay: float = 1.0
    pages: int = 0


class _Crawl:
    def __init__(self, *, scope, store: Store, max_pages, max_depth, rate_limit_per_host,
                 concurrency, respect_robots, include_subdomains, content_types,
                 user_agent, timeout, on_page, transport, retry_backoff, robots_cache):
        self.scope = scope
        self.store = store
        self.max_pages = max(1, int(max_pages))
        self.max_depth = max(0, int(max_depth))
        self.rate_limit = max(0.0, float(rate_limit_per_host))
        self.concurrency = max(1, min(int(concurrency), 16))
        self.respect_robots = bool(respect_robots)
        self.include_subdomains = bool(include_subdomains)
        self.content_types = [c.lower() for c in content_types]
        self.user_agent = user_agent
        self.timeout = timeout
        self.on_page = on_page
        self.transport = transport
        self.retry_backoff = retry_backoff
        self.robots = robots_cache
        self.queue: asyncio.Queue = asyncio.Queue()
        self.seen: Set[str] = set()
        self.hosts: Dict[str, _HostState] = {}
        self.seed_hosts: Set[str] = set()
        self.seed_domains: Set[str] = set()
        self.per_host_cap = self.max_pages
        self.client: Optional[httpx.AsyncClient] = None
        self.stats: Dict[str, Any] = {
            "pages_crawled": 0, "pages_indexed": 0, "pages_changed": 0,
            "pages_unchanged": 0, "pages_skipped": 0, "requests_sent": 0,
            "skipped": {}, "errors": [], "warnings": [],
            "seeds_accepted": [], "seeds_refused": [], "hosts": [],
            "timed_out": False,
        }

    # -- bookkeeping ---------------------------------------------------------
    def _skip(self, reason: str, url: str = "") -> None:
        self.stats["pages_skipped"] += 1
        self.stats["skipped"][reason] = self.stats["skipped"].get(reason, 0) + 1
        logger.debug("skip %s: %s", reason, url)

    def _error(self, url: str, error: str) -> None:
        if len(self.stats["errors"]) < MAX_ERRORS_KEPT:
            self.stats["errors"].append({"url": url, "error": error})

    def _host_state(self, host: str) -> _HostState:
        st = self.hosts.get(host)
        if st is None:
            st = self.hosts[host] = _HostState(delay=self.rate_limit)
        return st

    # -- the only place a request is ever sent -----------------------------
    async def _get(self, url: str, *, want_body: bool = True,
                   any_type: bool = False) -> FetchedResponse:
        """Scope-checked, rate-limited GET with retries. Raises on final failure."""
        url = check_scope(self.scope, url)             # safety rule 1: always re-check
        st = self._host_state(url_host(url))
        last_exc: Optional[Exception] = None
        for attempt in range(MAX_RETRIES + 1):
            async with st.lock:                        # per-host pacing
                wait = st.next_time - time.monotonic()
                if wait > 0:
                    await asyncio.sleep(wait)
                st.next_time = time.monotonic() + st.delay
            self.stats["requests_sent"] += 1
            retry_after = 0.0
            try:
                assert self.client is not None
                async with self.client.stream("GET", url) as resp:
                    ctype = resp.headers.get("content-type", "")
                    mime = _mime(ctype)
                    fetched = FetchedResponse(
                        url=url, status_code=resp.status_code,
                        headers=filter_headers(resp.headers, resp.headers.get_list("set-cookie")),
                        content_type=mime,
                        charset=(re.search(r"charset\s*=\s*[\"']?([\w.:-]+)", ctype, re.I) or [None, None])[1],
                    )
                    loc = resp.headers.get("location")
                    if 300 <= resp.status_code < 400 and loc:
                        fetched.location = canonicalize_url(loc, base=url)
                    wanted = any_type or any(mime.startswith(c) for c in self.content_types)
                    if want_body and wanted and resp.status_code < 500 and resp.status_code != 429:
                        chunks, size = [], 0
                        async for chunk in resp.aiter_bytes():
                            size += len(chunk)
                            if size > MAX_BODY_BYTES:
                                chunks.append(chunk[: len(chunk) - (size - MAX_BODY_BYTES)])
                                fetched.truncated = True
                                break
                            chunks.append(chunk)
                        fetched.body = b"".join(chunks)
                        fetched.body_fetched = True
                        fetched.body_size = len(fetched.body)
                    else:
                        try:
                            fetched.body_size = int(resp.headers.get("content-length") or 0)
                        except ValueError:
                            fetched.body_size = 0
                    if resp.status_code == 429:
                        try:
                            retry_after = min(float(resp.headers.get("retry-after") or 0), 30.0)
                        except ValueError:
                            retry_after = 0.0
                self.client.cookies.clear()            # stateless: never replay cookies
                if fetched.status_code < 500 and fetched.status_code != 429:
                    return fetched
                last_exc = httpx.HTTPError(f"HTTP {fetched.status_code}")
            except (httpx.TransportError, httpx.DecodingError) as exc:
                last_exc = exc
            if attempt < MAX_RETRIES:
                await asyncio.sleep(max(retry_after, self.retry_backoff * (2 ** attempt)))
        raise last_exc or httpx.HTTPError("request failed")

    # -- robots + sitemaps ---------------------------------------------------
    async def _robots_fetch(self, robots_url: str) -> Tuple[Optional[int], str]:
        try:
            resp = await self._get(robots_url, any_type=True)
            for _ in range(3):         # e.g. http -> https; each hop is scope-checked
                if not resp.location:
                    break
                resp = await self._get(resp.location, any_type=True)
        except OutOfScope:
            self.stats["warnings"].append(
                f"{robots_url} is outside the scope and was not fetched; "
                "no robots rules could be applied for that origin.")
            return 404, ""
        except Exception as exc:  # noqa: BLE001
            self._error(robots_url, f"robots.txt unreachable: {type(exc).__name__}: {exc}")
            return None, ""
        if resp.status_code == 200 and resp.content_type.startswith("text/html"):
            return 404, ""         # an HTML soft-404, not a robots file
        return resp.status_code, resp.body.decode("utf-8", "replace")

    async def _rules(self, url: str) -> robots_mod.RobotsRules:
        rules = await self.robots.get(url, self._robots_fetch)
        delay = rules.crawl_delay(self.user_agent)
        if self.respect_robots and delay is not None:
            st = self._host_state(url_host(url))
            st.delay = max(self.rate_limit, delay)     # never faster than configured
        return rules

    async def _discover(self, origin: str) -> None:
        """robots.txt + sitemap discovery for one seed origin."""
        rules = await self._rules(origin + "/")
        for path in rules.listed_paths(self.user_agent)[:50]:
            self._enqueue(origin + path, 1, "robots")
        sitemaps = [origin + "/sitemap.xml"] + list(rules.sitemaps)
        done: Set[str] = set()
        while sitemaps and len(done) < MAX_SITEMAPS_PER_ORIGIN:
            sm_url = canonicalize_url(sitemaps.pop(0))
            if not sm_url or sm_url in done or not self._followable(sm_url):
                continue
            done.add(sm_url)
            if self.respect_robots and not rules.is_allowed(sm_url, self.user_agent):
                continue
            try:
                resp = await self._get(sm_url, any_type=True)
            except OutOfScope:
                continue
            except Exception as exc:  # noqa: BLE001
                logger.debug("sitemap %s failed: %s", sm_url, exc)
                continue
            if resp.status_code != 200 or not resp.body:
                continue
            body = resp.body
            if body[:2] == b"\x1f\x8b":
                try:
                    body = gzip.GzipFile(fileobj=io.BytesIO(body)).read(MAX_BODY_BYTES)
                except (OSError, EOFError):
                    continue
            text = body.decode("utf-8", "replace")
            # <loc> values are pulled with a regex: no XML parser, no entity expansion.
            locs = [m.strip().replace("&amp;", "&")
                    for m in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", text, re.I)]
            if re.search(r"<sitemapindex[\s>]", text, re.I):
                sitemaps.extend(locs[:MAX_SITEMAPS_PER_ORIGIN])
            else:
                for loc in locs[: self.max_pages * 2]:
                    self._enqueue(loc, 1, "sitemap")

    # -- frontier ------------------------------------------------------------
    def _followable(self, url: str) -> bool:
        host = url_host(url)
        if host in self.seed_hosts:
            return True
        return self.include_subdomains and registrable_domain(host) in self.seed_domains

    def _enqueue(self, url: str, depth: int, source: str) -> bool:
        canonical = canonicalize_url(url)
        if canonical is None or canonical in self.seen:
            return False
        self.seen.add(canonical)
        if depth > self.max_depth:
            self._skip("max_depth", canonical)
            return False
        if not self._followable(canonical):
            logger.debug("not following off-host link %s", canonical)
            return False
        try:
            check_scope(self.scope, canonical)         # scope re-check on EVERY new URL
        except OutOfScope as exc:
            logger.debug("out of scope, not enqueued: %s (%s)", canonical, exc)
            self._skip("out_of_scope", canonical)
            return False
        self.queue.put_nowait((canonical, depth, source))
        return True

    async def _process(self, url: str, depth: int, source: str) -> None:
        from . import indexer          # late import: indexer imports this module

        host = url_host(url)
        st = self._host_state(host)
        if self.stats["pages_crawled"] >= self.max_pages:
            return self._skip("max_pages", url)
        if st.pages >= self.per_host_cap:
            return self._skip("per_host_cap", url)
        rules = await self._rules(url)
        if self.respect_robots and not rules.is_allowed(url, self.user_agent):
            return self._skip("robots_disallowed", url)
        # Reserve the budget slot before awaiting so concurrent workers cannot overshoot.
        if self.stats["pages_crawled"] >= self.max_pages or st.pages >= self.per_host_cap:
            return self._skip("max_pages", url)
        self.stats["pages_crawled"] += 1
        st.pages += 1
        try:
            resp = await self._get(url)
        except OutOfScope:
            self.stats["pages_crawled"] -= 1
            st.pages -= 1
            return self._skip("out_of_scope", url)
        except Exception as exc:  # noqa: BLE001 - retries exhausted
            return self._error(url, f"{type(exc).__name__}: {exc}")

        result = await indexer.index_page(resp, url, store=self.store, source=source)
        self.stats["pages_indexed"] += 1
        self.stats["pages_changed" if result["changed"] else "pages_unchanged"] += 1
        if self.on_page is not None:
            try:
                out = self.on_page(result["page"])
                if inspect.isawaitable(out):
                    await out
            except Exception as exc:  # noqa: BLE001 - a callback must not kill the crawl
                logger.debug("on_page callback failed: %s", exc)

        if resp.location:
            self._enqueue(resp.location, depth, source)
        if not result.get("nofollow"):
            for link in result["links"]:
                if link["kind"] == "link" and not link.get("nofollow"):
                    self._enqueue(link["url"], depth + 1, "link")

    async def _worker(self) -> None:
        while True:
            url, depth, source = await self.queue.get()
            try:
                await self._process(url, depth, source)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                logger.exception("crawl worker error on %s", url)
                self._error(url, f"internal: {type(exc).__name__}: {exc}")
            finally:
                self.queue.task_done()

    async def run(self, seeds: List[str]) -> None:
        origins: List[str] = []
        accepted: List[str] = []
        for seed in seeds:
            try:
                canonical = check_scope(self.scope, seed)
            except OutOfScope as exc:
                self.stats["seeds_refused"].append({"url": seed, "error": str(exc)})
                self._error(seed, f"out_of_scope: {exc}")
                continue
            accepted.append(canonical)
            host = url_host(canonical)
            self.seed_hosts.add(host)
            self.seed_domains.add(registrable_domain(host))
            origin = robots_mod.origin_of(canonical)
            if origin not in origins:
                origins.append(origin)
        self.stats["seeds_accepted"] = accepted
        self.stats["hosts"] = sorted(self.seed_hosts)
        if not accepted:
            return                                     # nothing in scope: no request is sent
        self.per_host_cap = max(10, self.max_pages // len(self.seed_hosts))

        self.client = httpx.AsyncClient(
            follow_redirects=False,                    # redirects are re-checked like links
            timeout=self.timeout,
            headers={"User-Agent": self.user_agent,
                     "Accept": ", ".join(self.content_types) + ", */*;q=0.1"},
            transport=self.transport,
        )
        workers: List[asyncio.Task] = []
        try:
            for seed in accepted:
                self._enqueue(seed, 0, "seed")
            for origin in origins:
                await self._discover(origin)
            workers = [asyncio.ensure_future(self._worker()) for _ in range(self.concurrency)]
            await self.queue.join()
        finally:
            for w in workers:
                w.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
            await self.client.aclose()


async def crawl(
    seeds: List[str],
    *,
    max_pages: int = 500,
    max_depth: int = 3,
    rate_limit_per_host: float = 1.0,
    concurrency: int = 4,
    respect_robots: bool = True,
    include_subdomains: bool = False,
    content_types: List[str] = DEFAULT_CONTENT_TYPES,
    user_agent: str = DEFAULT_USER_AGENT,
    timeout: int = 15,
    on_page=None,
    # --- extras beyond the base signature (all optional) ---
    scope=None,                       # defaults to the suite's currently loaded scope
    store: Optional[Store] = None,    # defaults to Store() at the configured DB path
    total_timeout: float = DEFAULT_TOTAL_TIMEOUT,
    transport: Optional[httpx.AsyncBaseTransport] = None,   # tests inject a mock here
    retry_backoff: float = 0.5,
    robots_cache: Optional[robots_mod.RobotsCache] = None,
) -> dict:
    """Crawl ``seeds`` read-only and index what is found.

    Returns ``{"pages_crawled", "pages_indexed", "pages_skipped", "errors", ...}``.
    Seeds outside the scope are refused (listed in ``seeds_refused``); if none
    is in scope no request is sent at all.
    """
    if isinstance(seeds, str):
        seeds = [seeds]
    if scope is None:
        scope = current_scope()
    own_store = store is None
    if own_store:
        store = Store()
    assert store is not None
    job = _Crawl(
        scope=scope, store=store, max_pages=max_pages, max_depth=max_depth,
        rate_limit_per_host=rate_limit_per_host, concurrency=concurrency,
        respect_robots=respect_robots, include_subdomains=include_subdomains,
        content_types=list(content_types), user_agent=user_agent, timeout=timeout,
        on_page=on_page, transport=transport, retry_backoff=retry_backoff,
        robots_cache=robots_cache or robots_mod.CACHE,
    )
    started, t0 = now_iso(), time.monotonic()
    job.stats["started_at"] = started
    seed_hosts = sorted({url_host(c) for c in (canonicalize_url(s) for s in seeds) if c
                         and in_scope(scope, c)})
    runs = {h: store.start_crawl_run(h) for h in seed_hosts}
    for h in seed_hosts:
        ACTIVE_HOSTS[h] = ACTIVE_HOSTS.get(h, 0) + 1
    status = "completed"
    try:
        await asyncio.wait_for(job.run(list(seeds)), timeout=total_timeout)
    except asyncio.TimeoutError:
        status = "timed_out"
        job.stats["timed_out"] = True
        job._error("", f"total time limit of {total_timeout:.0f}s reached; crawl stopped early")
    except BaseException:
        status = "failed"
        raise
    finally:
        for h in seed_hosts:
            ACTIVE_HOSTS[h] = ACTIVE_HOSTS.get(h, 1) - 1
            if ACTIVE_HOSTS[h] <= 0:
                ACTIVE_HOSTS.pop(h, None)
        try:
            for h, run_id in runs.items():
                store.finish_crawl_run(run_id, status, job.hosts[h].pages if h in job.hosts else 0)
        finally:
            if own_store:
                store.close()
    job.stats["finished_at"] = now_iso()
    job.stats["duration_seconds"] = round(time.monotonic() - t0, 2)
    job.stats["status"] = status
    return job.stats
