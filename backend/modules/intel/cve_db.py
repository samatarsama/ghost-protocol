"""CVE lookup for a (vendor, product, version): NVD API 2.0, cached, with an
offline fallback.

Order of answers:
  1. a cache file younger than 24 h,
  2. NVD (``cpeName`` for a known version, ``virtualMatchString`` otherwise),
  3. ``cve_fallback.json``, a small bundled index, when NVD cannot be reached
     or answers with an error. Fallback answers are never cached.

NVD allows 5 requests per rolling 30 s without an API key and 50 with one
(``NVD_API_KEY``); a sliding-window limiter keeps us under that. After a
network failure NVD is left alone for ``DOWN_COOLDOWN`` seconds so a scan
with many components does not pay one timeout per component.
"""
import asyncio
import collections
import json
import logging
import os
import re
import tempfile
import time

import httpx

from . import version_scanner

logger = logging.getLogger("recon_suite.cve_db")

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
FALLBACK_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cve_fallback.json")
CACHE_TTL = 24 * 3600
TIMEOUT = 20.0
RESULTS_PER_PAGE = 200
RATE_WINDOW = 30.0
RATE_LIMIT_ANON = 5
RATE_LIMIT_KEYED = 50
RETRIES_BUSY = 1
BACKOFF_BUSY = 6.0
DOWN_COOLDOWN = 300.0
REFERENCES_MAX = 10

_transport = None  # tests set this to an httpx.MockTransport
_down_until = 0.0
_fallback_index = None


class NvdError(RuntimeError):
    """NVD gave no usable answer (status 0 = no HTTP answer at all)."""

    def __init__(self, status, detail=""):
        self.status = status
        what = f"HTTP {status}" if status else "unreachable"
        super().__init__(f"NVD {what}: {detail}" if detail else f"NVD {what}")


# ---------------------------------------------------------------------------
# Identity: display names -> CPE vendor/product
# ---------------------------------------------------------------------------
def _norm(value):
    return re.sub(r"\s+", "_", str(value or "").strip().lower())


def resolve_cpe(product, vendor, version=None, cpe=None):
    """(cpe_vendor, cpe_product) for a detection.

    An explicit ``cpe`` wins; otherwise the fingerprints table translates
    scanner product names (``apache`` -> ``apache:http_server``); otherwise
    the names are used as given.
    """
    template = cpe or (version_scanner.product_index().get(_norm(product)) or {}).get("cpe")
    if template:
        parts = re.split(r"(?<!\\):", template)
        if len(parts) >= 5 and parts[0] == "cpe":
            return parts[3], parts[4]
    return _norm(vendor), _norm(product)


def cpe_name(cpe_vendor, cpe_product, version):
    return f"cpe:2.3:a:{cpe_vendor}:{cpe_product}:{version}:*:*:*:*:*:*:*"


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------
def api_key():
    return os.environ.get("NVD_API_KEY", "").strip()


def rate_limit():
    override = os.environ.get("NVD_RATE_LIMIT", "").strip()
    if override.isdigit() and int(override) > 0:
        return int(override)
    return RATE_LIMIT_KEYED if api_key() else RATE_LIMIT_ANON


class RateLimiter:
    """At most ``limit()`` acquisitions per rolling ``window`` seconds."""

    def __init__(self, limit, window):
        self._limit = limit
        self.window = window
        self._stamps = collections.deque()
        self._lock = None
        self._loop = None

    def _get_lock(self):
        loop = asyncio.get_running_loop()
        if self._lock is None or self._loop is not loop:
            self._lock, self._loop = asyncio.Lock(), loop
        return self._lock

    async def acquire(self):
        async with self._get_lock():
            while True:
                now = time.monotonic()
                while self._stamps and now - self._stamps[0] >= self.window:
                    self._stamps.popleft()
                if len(self._stamps) < self._limit():
                    self._stamps.append(now)
                    return
                await asyncio.sleep(self.window - (now - self._stamps[0]) + 0.01)

    def reset(self):
        self._stamps.clear()


_limiter = RateLimiter(rate_limit, RATE_WINDOW)


def reset_state():
    """Forget the NVD-down cooldown and the limiter history (tests, manual retry)."""
    global _down_until
    _down_until = 0.0
    _limiter.reset()


# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------
def cache_dir():
    """First usable of $RECON_NVD_CACHE_DIR, ~/.cache/recon_suite/nvd, /tmp/recon_suite_nvd."""
    candidates = [os.environ.get("RECON_NVD_CACHE_DIR", "").strip(),
                  os.path.join(os.path.expanduser("~"), ".cache", "recon_suite", "nvd"),
                  os.path.join(tempfile.gettempdir(), "recon_suite_nvd")]
    for path in candidates:
        if not path:
            continue
        try:
            os.makedirs(path, exist_ok=True)
        except OSError:
            continue
        if os.access(path, os.W_OK):
            return path
    return None


def _safe(part):
    return re.sub(r"[^A-Za-z0-9._+-]", "-", str(part))[:80] or "any"


def cache_path(cpe_vendor, cpe_product, version):
    base = cache_dir()
    if base is None:
        return None
    return os.path.join(base, f"{_safe(cpe_vendor)}_{_safe(cpe_product)}_{_safe(version or 'any')}.json")


def cache_read(cpe_vendor, cpe_product, version):
    """The cached entry, or None when missing, unreadable or older than the TTL."""
    path = cache_path(cpe_vendor, cpe_product, version)
    if not path:
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            entry = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(entry, dict) or not isinstance(entry.get("cves"), list):
        return None
    try:
        age = time.time() - float(entry.get("fetched_at", 0))
    except (TypeError, ValueError):
        return None
    if age < 0 or age >= CACHE_TTL:
        return None
    return entry


def cache_write(cpe_vendor, cpe_product, version, cves, total):
    path = cache_path(cpe_vendor, cpe_product, version)
    if not path:
        return None
    entry = {"fetched_at": time.time(), "vendor": cpe_vendor, "product": cpe_product,
             "version": version, "total": total, "cves": cves}
    tmp = f"{path}.{os.getpid()}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(entry, fh)
        os.replace(tmp, path)
    except OSError:
        return None
    return path


# ---------------------------------------------------------------------------
# NVD
# ---------------------------------------------------------------------------
def _pick_metric(metrics):
    """Best available CVSS block: v3.1, then v3.0, then v4.0, then v2."""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        entries = [m for m in metrics.get(key) or [] if isinstance(m, dict)]
        if not entries:
            continue
        metric = next((m for m in entries if m.get("type") == "Primary"), entries[0])
        data = metric.get("cvssData") or {}
        score = data.get("baseScore")
        severity = data.get("baseSeverity") or metric.get("baseSeverity")
        if not severity and score is not None:
            from .cvss import severity_from_score
            severity = severity_from_score(score).upper()
        return {"version": str(data.get("version") or key[len("cvssMetricV"):]),
                "baseScore": score, "baseSeverity": severity,
                "vectorString": data.get("vectorString")}
    return None


def parse_cve(item):
    cve = item.get("cve") if isinstance(item.get("cve"), dict) else item
    descriptions = [d for d in cve.get("descriptions") or [] if isinstance(d, dict)]
    description = next((d.get("value") for d in descriptions if d.get("lang") == "en"),
                       descriptions[0].get("value") if descriptions else "")
    cwes = []
    for weakness in cve.get("weaknesses") or []:
        for d in weakness.get("description") or []:
            value = d.get("value")
            if value and value.startswith("CWE-") and value not in cwes:
                cwes.append(value)
    references = []
    for ref in cve.get("references") or []:
        url = ref.get("url") if isinstance(ref, dict) else None
        if url and url not in references:
            references.append(url)
    return {
        "id": cve.get("id"),
        "description": (description or "").strip(),
        "cvss": _pick_metric(cve.get("metrics") or {}),
        "published": cve.get("published"),
        "references": references[:REFERENCES_MAX],
        "cwe": cwes,
    }


def _score(cve):
    score = (cve.get("cvss") or {}).get("baseScore")
    return score if isinstance(score, (int, float)) else -1.0


def _sorted(cves):
    return sorted(cves, key=lambda c: (-_score(c), c.get("id") or ""))


def parse_nvd(payload):
    items = payload.get("vulnerabilities") or []
    cves = [parse_cve(item) for item in items if isinstance(item, dict)]
    return _sorted([c for c in cves if c["id"]]), int(payload.get("totalResults") or len(cves))


async def query_nvd(cpe_vendor, cpe_product, version=None):
    """One NVD request. Returns (cves, total). Raises NvdError."""
    global _down_until
    if time.monotonic() < _down_until:
        raise NvdError(0, "skipped, still in cooldown after an earlier failure")
    if version:
        params = {"cpeName": cpe_name(cpe_vendor, cpe_product, version)}
    else:
        params = {"virtualMatchString": f"cpe:2.3:a:{cpe_vendor}:{cpe_product}"}
    params["resultsPerPage"] = RESULTS_PER_PAGE
    headers = {"User-Agent": version_scanner.USER_AGENT}
    key = api_key()
    if key:
        headers["apiKey"] = key
    kwargs = {"timeout": TIMEOUT, "headers": headers}
    if _transport is not None:
        kwargs["transport"] = _transport
    async with httpx.AsyncClient(**kwargs) as client:
        for attempt in range(RETRIES_BUSY + 1):
            await _limiter.acquire()
            try:
                resp = await client.get(NVD_URL, params=params)
            except httpx.HTTPError as exc:
                _down_until = time.monotonic() + DOWN_COOLDOWN
                detail = f"{exc.__class__.__name__}: {exc}"
                raise NvdError(0, detail.replace(key, "***")[:200] if key else detail[:200]) from None
            if resp.status_code in (429, 503) and attempt < RETRIES_BUSY:
                await asyncio.sleep(BACKOFF_BUSY)
                continue
            break
    if not resp.is_success:
        raise NvdError(resp.status_code, (resp.headers.get("message") or resp.text or "")[:200])
    try:
        payload = resp.json()
    except ValueError:
        raise NvdError(resp.status_code, "response was not JSON") from None
    if not isinstance(payload, dict):
        raise NvdError(resp.status_code, "unexpected response shape")
    return parse_nvd(payload)


# ---------------------------------------------------------------------------
# Offline fallback
# ---------------------------------------------------------------------------
def version_tuple(version):
    """Leading numeric dotted part as a tuple: '2.4.1' -> (2, 4, 1), '1.0.1e' -> (1, 0, 1)."""
    match = re.match(r"\s*v?(\d+(?:\.\d+)*)", str(version or ""))
    return tuple(int(p) for p in match.group(1).split(".")) if match else ()


def _cmp(a, b):
    width = max(len(a), len(b))
    a, b = a + (0,) * (width - len(a)), b + (0,) * (width - len(b))
    return (a > b) - (a < b)


def version_in_ranges(version, ranges):
    ver = version_tuple(version)
    if not ver:
        return False
    for rng in ranges or []:
        if "ge" in rng and _cmp(ver, version_tuple(rng["ge"])) < 0:
            continue
        if "le" in rng and _cmp(ver, version_tuple(rng["le"])) > 0:
            continue
        if "lt" in rng and _cmp(ver, version_tuple(rng["lt"])) >= 0:
            continue
        return True
    return False


def load_fallback():
    global _fallback_index
    if _fallback_index is None:
        try:
            with open(FALLBACK_PATH, "r", encoding="utf-8") as fh:
                _fallback_index = json.load(fh).get("cves", [])
        except (OSError, ValueError) as exc:
            logger.error("cannot read fallback CVE index %s: %s", FALLBACK_PATH, exc)
            _fallback_index = []
    return _fallback_index


def fallback_lookup(cpe_vendor, cpe_product, version=None):
    """Matches from the bundled index. Without a version every entry for the
    product is returned, flagged ``version_unconfirmed``."""
    out = []
    for entry in load_fallback():
        if entry.get("vendor") != cpe_vendor or entry.get("product") != cpe_product:
            continue
        if version and not version_in_ranges(version, entry.get("ranges")):
            continue
        cve = {k: entry.get(k) for k in ("id", "description", "cvss", "published", "references", "cwe")}
        cve["source"] = "fallback"
        if entry.get("note"):
            cve["note"] = entry["note"]
        if not version:
            cve["version_unconfirmed"] = True
        out.append(cve)
    return _sorted(out)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
async def lookup_cves_detailed(product, vendor, version=None, *, cpe=None, use_cache=True) -> dict:
    """Like ``lookup_cves`` but says where the answer came from.

    ``source`` is ``cache``, ``nvd`` or ``fallback``; ``error`` carries the
    NVD failure when the fallback was used; ``total`` is NVD's own count
    (``cves`` holds at most one page of it).
    """
    version = str(version).strip() if version not in (None, "") else None
    if version in ("*", "-"):
        version = None
    cpe_vendor, cpe_product = resolve_cpe(product, vendor, version, cpe)
    base = {"vendor": cpe_vendor, "product": cpe_product, "version": version,
            "cpe": cpe_name(cpe_vendor, cpe_product, version or "*"), "error": None}
    if not cpe_vendor or not cpe_product:
        raise ValueError("product and vendor are required")

    if use_cache:
        cached = cache_read(cpe_vendor, cpe_product, version)
        if cached is not None:
            return dict(base, source="cache", cves=cached["cves"],
                        total=cached.get("total", len(cached["cves"])),
                        fetched_at=cached.get("fetched_at"))
    if os.environ.get("RECON_NVD_OFFLINE", "").strip() in ("1", "true", "yes"):
        error = "RECON_NVD_OFFLINE is set"
    else:
        try:
            cves, total = await query_nvd(cpe_vendor, cpe_product, version)
        except NvdError as exc:
            error = str(exc)
        else:
            cache_write(cpe_vendor, cpe_product, version, cves, total)
            return dict(base, source="nvd", cves=cves, total=total, fetched_at=time.time())
    cves = fallback_lookup(cpe_vendor, cpe_product, version)
    logger.warning("NVD unreachable, using fallback index for %s:%s:%s (%d match(es)) - %s",
                   cpe_vendor, cpe_product, version or "*", len(cves), error)
    return dict(base, source="fallback", cves=cves, total=len(cves), error=error)


async def lookup_cves(product: str, vendor: str, version=None) -> list:
    """CVEs affecting ``vendor:product:version``, worst CVSS score first."""
    return (await lookup_cves_detailed(product, vendor, version))["cves"]
