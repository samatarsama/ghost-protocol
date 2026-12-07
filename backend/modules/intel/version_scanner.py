"""Passive-ish version detection for one web target.

``scan_versions(url)`` fetches the page plus a short list of well-known paths
on the same origin (all GET, all in parallel) and matches what comes back
against ``fingerprints.json``: response headers, generator meta tags, HTML
comments, version-revealing files, script/link asset paths and the favicon
hash. Every URL is scope-checked before it is requested; redirects are only
followed by hand, and only while they stay in scope.

Nothing here talks to a CVE source; see ``cve_db`` for that.
"""
import asyncio
import base64
import functools
import json
import os
import re
from urllib.parse import urljoin, urlsplit

import httpx

from ..recon._compat import OutOfScope, ensure_in_scope, in_scope  # noqa: F401

FINGERPRINTS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fingerprints.json")
USER_AGENT = "recon-suite-version-scanner/0.1"
MAX_BODY = 512 * 1024
MAX_REDIRECTS = 3
CONCURRENCY = 8
EVIDENCE_MAX = 160

_transport = None  # tests set this to an httpx.MockTransport

_CONF_RANK = {"high": 0, "medium": 1, "low": 2}
_VERSION_RE = re.compile(r"^v?(\d+(?:\.\d+)*)")
_EXACT_VERSION_RE = re.compile(r"^v?=?\s*(\d+(?:\.\d+)+)$")


# ---------------------------------------------------------------------------
# Fingerprints
# ---------------------------------------------------------------------------
@functools.lru_cache(maxsize=1)
def load_fingerprints() -> dict:
    """The raw fingerprints table, as stored on disk."""
    with open(FINGERPRINTS_PATH, "r", encoding="utf-8") as fh:
        return json.load(fh)


@functools.lru_cache(maxsize=1)
def _compiled() -> dict:
    table = load_fingerprints()
    out = {}
    for section in ("headers", "generator", "body", "paths", "robots", "libraries"):
        out[section] = [dict(entry, _re=re.compile(entry["regex"], re.I))
                        for entry in table.get(section, [])]
    return out


@functools.lru_cache(maxsize=1)
def product_index() -> dict:
    """product name -> {"vendor", "cpe"} for every product the table knows."""
    table = load_fingerprints()
    index = {}
    entries = []
    for section in ("headers", "generator", "body", "paths", "robots", "libraries"):
        entries.extend(table.get(section, []))
    entries.extend(table.get("favicon", {}).values())
    entries.extend(table.get("packages", {}).values())
    for entry in entries:
        name = (entry.get("product") or "").lower()
        if name and name not in index:
            index[name] = {"vendor": entry.get("vendor"), "cpe": entry.get("cpe")}
    return index


def known_products() -> list:
    return sorted(product_index())


def fill_cpe(template, version):
    if not template:
        return None
    return template.replace("{version}", version if version else "*")


# ---------------------------------------------------------------------------
# MurmurHash3 (x86, 32-bit) and the Shodan-style favicon hash
# ---------------------------------------------------------------------------
def murmur3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3_x86_32 as a signed 32-bit int (same value as ``mmh3.hash``)."""
    c1, c2, mask = 0xCC9E2D51, 0x1B873593, 0xFFFFFFFF
    h = seed & mask
    length = len(data)
    tail_at = length - (length & 3)
    for i in range(0, tail_at, 4):
        k = int.from_bytes(data[i:i + 4], "little")
        k = (k * c1) & mask
        k = ((k << 15) | (k >> 17)) & mask
        k = (k * c2) & mask
        h ^= k
        h = ((h << 13) | (h >> 19)) & mask
        h = (h * 5 + 0xE6546B64) & mask
    tail = data[tail_at:]
    if tail:
        k = int.from_bytes(tail, "little")
        k = (k * c1) & mask
        k = ((k << 15) | (k >> 17)) & mask
        k = (k * c2) & mask
        h ^= k
    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & mask
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & mask
    h ^= h >> 16
    return h - 0x100000000 if h & 0x80000000 else h


def favicon_hash(data: bytes) -> int:
    """Shodan's ``http.favicon.hash``: mmh3 of the newline-wrapped base64 body."""
    return murmur3_32(base64.encodebytes(data))


# ---------------------------------------------------------------------------
# Detection helpers (pure functions over already-fetched data)
# ---------------------------------------------------------------------------
def _clip(text):
    text = " ".join(str(text).split())
    return text if len(text) <= EVIDENCE_MAX else text[:EVIDENCE_MAX] + "..."


def _version_of(match):
    if not match.re.groups:
        return None
    version = match.group(1)
    return version.strip(".") or None if version else None


def _detection(entry, source, version, evidence, default_conf):
    det = {
        "source": source,
        "product": entry.get("product"),
        "vendor": entry.get("vendor"),
        "version": version,
        "cpe": fill_cpe(entry.get("cpe"), version),
        "evidence": _clip(evidence),
        "confidence": entry.get("confidence") or default_conf,
    }
    if entry.get("note"):
        det["note"] = entry["note"]
    return det


def _header_items(headers):
    if hasattr(headers, "multi_items"):
        return headers.multi_items()
    return list(dict(headers or {}).items())


def detect_headers(headers) -> list:
    out = []
    items = _header_items(headers)
    for entry in _compiled()["headers"]:
        wanted = entry["header"].lower()
        for name, value in items:
            if name.lower() != wanted:
                continue
            for match in entry["_re"].finditer(value):
                version = _version_of(match)
                out.append(_detection(entry, "header", version, f"{entry['header']}: {value}",
                                      "high" if version else "medium"))
    return out


_META_TAG_RE = re.compile(r"<meta\b[^>]*>", re.I)
_ATTR_RE = re.compile(r"""([a-zA-Z_:][-\w:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""")


def _attrs(tag):
    return {m.group(1).lower(): next((g for g in m.groups()[1:] if g is not None), "")
            for m in _ATTR_RE.finditer(tag)}


def detect_generator(html) -> list:
    out = []
    for tag in _META_TAG_RE.findall(html or ""):
        attrs = _attrs(tag)
        if attrs.get("name", "").lower() != "generator":
            continue
        content = attrs.get("content", "").strip()
        for entry in _compiled()["generator"]:
            match = entry["_re"].search(content)
            if match:
                version = _version_of(match)
                out.append(_detection(entry, "body", version, f'meta generator: "{content}"',
                                      "high" if version else "medium"))
    return out


def detect_body(html) -> list:
    """Generator meta tags, HTML comments and other markup tells."""
    html = html or ""
    out = detect_generator(html)
    for entry in _compiled()["body"]:
        match = entry["_re"].search(html)
        if match:
            version = _version_of(match)
            out.append(_detection(entry, "body", version, match.group(0),
                                  "high" if version else "medium"))
    return out


_ASSET_TAG_RE = re.compile(r"<(?:script|link)\b[^>]*>", re.I)


def asset_urls(html) -> list:
    urls = []
    for tag in _ASSET_TAG_RE.findall(html or ""):
        attrs = _attrs(tag)
        ref = attrs.get("src") if tag[1:7].lower() == "script" else attrs.get("href")
        if ref and ref not in urls:
            urls.append(ref)
    return urls


def detect_libraries(html) -> list:
    """Client-side libraries, from <script src> / <link href> paths only."""
    out = []
    for ref in asset_urls(html):
        for entry in _compiled()["libraries"]:
            match = entry["_re"].search(ref)
            if match:
                out.append(_detection(entry, "library", _version_of(match), ref, "medium"))
    return out


def detect_path(path, text) -> list:
    out = []
    for entry in _compiled()["paths"]:
        if entry["path"] != path:
            continue
        match = entry["_re"].search(text or "")
        if match:
            version = _version_of(match)
            out.append(_detection(entry, "path", version, f"GET {path}: {match.group(0)}",
                                  "high" if version else "medium"))
    return out


def detect_robots(text) -> list:
    out = []
    for entry in _compiled()["robots"]:
        match = entry["_re"].search(text or "")
        if match:
            line = match.group(0).splitlines()[0]
            out.append(_detection(entry, "path", None, f"GET /robots.txt: {line}", "low"))
    return out


def _spec_version(spec):
    """(version, is_exact) from a manifest version spec such as ``^4.17.1``."""
    spec = str(spec or "").strip()
    exact = _EXACT_VERSION_RE.match(spec)
    if exact:
        return exact.group(1), True
    return None, False


def _json_or_none(text):
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def detect_manifest(path, text) -> list:
    """/package.json and /composer.json: the app itself plus known dependencies.

    A dependency pinned to an exact version is reported with it; a range
    (``^4.17.1``) says what was asked for, not what is installed, so the
    version is left empty and the range kept as evidence.
    """
    data = _json_or_none(text)
    if data is None:
        return []
    out = []
    packages = load_fingerprints().get("packages", {})
    name, version = data.get("name"), data.get("version")
    if isinstance(name, str) and isinstance(version, str) and _VERSION_RE.match(version):
        known = packages.get(name.lower())
        entry = known or {"product": name.lower(), "vendor": None, "cpe": None}
        out.append(_detection(entry, "path", _VERSION_RE.match(version).group(1),
                              f"GET {path}: name={name} version={version}", "medium"))
    deps = {}
    for key in ("dependencies", "devDependencies", "require", "require-dev"):
        if isinstance(data.get(key), dict):
            deps.update(data[key])
    engines = data.get("engines")
    if isinstance(engines, dict) and "node" in engines:
        deps.setdefault("node", engines["node"])
    extra = {"node": {"product": "node", "vendor": "nodejs", "cpe": "cpe:2.3:a:nodejs:node.js:{version}"},
             "php": {"product": "php", "vendor": "php", "cpe": "cpe:2.3:a:php:php:{version}"}}
    for dep, spec in deps.items():
        entry = packages.get(str(dep).lower()) or extra.get(str(dep).lower())
        if entry is None:
            continue
        pinned, exact = _spec_version(spec)
        out.append(_detection(entry, "path", pinned, f"GET {path}: {dep} {spec}",
                              "medium" if exact else "low"))
    return out


def _find_version(data, depth=0):
    if depth > 2 or not isinstance(data, dict):
        return None
    for key in ("version", "Version", "app_version", "build_version", "number", "tag"):
        value = data.get(key)
        if isinstance(value, (str, int, float)) and not isinstance(value, bool):
            match = _VERSION_RE.match(str(value).strip())
            if match:
                return match.group(1)
        if isinstance(value, dict):
            nested = _find_version(value, depth + 1)
            if nested:
                return nested
    return None


def detect_version_endpoint(path, text) -> list:
    """/api/version, /__version__, /version.json: a JSON document with a version."""
    data = _json_or_none(text)
    if data is None:
        return []
    version = _find_version(data)
    if not version:
        return []
    name = next((str(data[k]).strip().lower() for k in ("name", "app", "application", "service", "product")
                 if isinstance(data.get(k), str) and data[k].strip()), "")
    known = product_index().get(name)
    if known:
        entry = {"product": name, "vendor": known["vendor"], "cpe": known["cpe"]}
    else:
        entry = {"product": name or "application", "vendor": None, "cpe": None,
                 "note": "self-reported application version; product identity not fingerprinted"}
    return [_detection(entry, "path", version, f"GET {path}: {text[:120]}", "medium")]


def detect_favicon(data: bytes) -> list:
    if not data:
        return []
    digest = favicon_hash(data)
    entry = load_fingerprints().get("favicon", {}).get(str(digest))
    if not entry:
        return []
    return [_detection(entry, "favicon", None, f"favicon mmh3 hash {digest}", "medium")]


_ICON_TAG_RE = re.compile(r"<link\b[^>]*>", re.I)


def favicon_href(html):
    for tag in _ICON_TAG_RE.findall(html or ""):
        attrs = _attrs(tag)
        if "icon" in attrs.get("rel", "").lower().split() and attrs.get("href"):
            return attrs["href"]
    return None


def _is_prefix_version(short, full):
    return bool(short) and bool(full) and full != short and full.startswith(short + ".")


def dedup(detections) -> list:
    """One row per (vendor, product, version), best confidence first seen wins.

    A row with no version, or with a version that is only a dotted prefix of
    another row's (``10`` next to ``10.0.1``), is dropped when the same
    product has a more specific row.
    """
    best = {}
    for det in detections:
        key = (det.get("vendor"), det.get("product"), det.get("version"))
        seen = best.get(key)
        if seen is None or _CONF_RANK.get(det["confidence"], 3) < _CONF_RANK.get(seen["confidence"], 3):
            best[key] = det
    out = []
    for (vendor, product, version), det in best.items():
        others = [v for (ve, pr, v) in best if ve == vendor and pr == product and v != version]
        if version is None and any(others):
            continue
        if any(_is_prefix_version(version, other) for other in others):
            continue
        out.append(det)
    out.sort(key=lambda d: (_CONF_RANK.get(d["confidence"], 3), d["product"] or "", d["version"] or ""))
    return out


# ---------------------------------------------------------------------------
# Fetching
# ---------------------------------------------------------------------------
def _origin(url):
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def probe_paths() -> list:
    table = load_fingerprints()
    paths = []
    for path in [e["path"] for e in table.get("paths", [])] + list(table.get("generic_paths", [])):
        if path not in paths:
            paths.append(path)
    return paths


def _client(timeout):
    kwargs = {
        "timeout": timeout,
        "follow_redirects": False,
        "headers": {"User-Agent": USER_AGENT, "Accept": "*/*"},
    }
    if os.environ.get("RECON_VERSIONS_INSECURE", "").strip() in ("1", "true", "yes"):
        kwargs["verify"] = False  # opt-in, for lab targets with self-signed certs
    if _transport is not None:
        kwargs["transport"] = _transport
    return httpx.AsyncClient(**kwargs)


async def _get(client, sem, url, errors):
    """One capped GET. Returns None (and records why) when there is no answer."""
    async with sem:
        try:
            async with client.stream("GET", url) as resp:
                chunks, size = [], 0
                async for chunk in resp.aiter_bytes():
                    chunks.append(chunk)
                    size += len(chunk)
                    if size >= MAX_BODY:
                        break
                content = b"".join(chunks)[:MAX_BODY]
                encoding = resp.encoding or "utf-8"
                try:
                    text = content.decode(encoding, "replace")
                except LookupError:
                    text = content.decode("utf-8", "replace")
                return {"url": url, "status": resp.status_code, "headers": resp.headers,
                        "content": content, "text": text}
        except httpx.HTTPError as exc:
            errors.append({"url": url, "error": f"{exc.__class__.__name__}: {exc}"[:200]})
            return None


async def _get_following(client, sem, url, errors):
    """GET that follows redirects by hand, refusing to leave the scope."""
    resp = None
    for _ in range(MAX_REDIRECTS + 1):
        resp = await _get(client, sem, url, errors)
        if resp is None or resp["status"] not in (301, 302, 303, 307, 308):
            return resp
        location = resp["headers"].get("location")
        if not location:
            return resp
        target = urljoin(url, location)
        if urlsplit(target).scheme not in ("http", "https") or not in_scope(url=target):
            errors.append({"url": url, "error": f"redirect to {target} not followed (out of scope)"})
            return resp
        url = target
    return resp


def _security_txt(text):
    fields = {}
    for line in (text or "").splitlines():
        key, sep, value = line.partition(":")
        key = key.strip().lower()
        if sep and key in ("contact", "expires", "policy", "preferred-languages", "canonical"):
            fields.setdefault(key, []).append(value.strip())
    return fields


async def scan_versions(url: str, *, timeout: int = 15) -> dict:
    """Detect product versions exposed by ``url``. The URL must be in scope."""
    url = (url or "").strip()
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError(f"not an http(s) URL: {url!r}")
    ensure_in_scope(url=url)

    origin = _origin(url)
    errors, skipped = [], []
    paths = []
    for path in probe_paths():
        target = origin + path
        if in_scope(url=target):
            paths.append(path)
        else:
            skipped.append(target)
    favicon_default = origin + "/favicon.ico"
    favicon_ok = in_scope(url=favicon_default)

    sem = asyncio.Semaphore(CONCURRENCY)
    async with _client(timeout) as client:
        jobs = [_get_following(client, sem, url, errors)]
        jobs += [_get(client, sem, origin + path, errors) for path in paths]
        if favicon_ok:
            jobs.append(_get(client, sem, favicon_default, errors))
        results = await asyncio.gather(*jobs)
        main = results[0]
        probes = dict(zip(paths, results[1:1 + len(paths)]))
        favicon = results[-1] if favicon_ok else None

        # A <link rel="icon"> that points somewhere else replaces /favicon.ico.
        declared = favicon_href(main["text"]) if main else None
        if declared:
            declared = urljoin(main["url"], declared)
            if declared != favicon_default and urlsplit(declared).scheme in ("http", "https"):
                if in_scope(url=declared):
                    favicon = await _get(client, sem, declared, errors) or favicon
                else:
                    skipped.append(declared)

    detections = []
    extras = {}
    if main is not None:
        detections += detect_headers(main["headers"])
        detections += detect_body(main["text"])
        detections += detect_libraries(main["text"])
    for path, resp in probes.items():
        if resp is None:
            continue
        detections += detect_headers(resp["headers"])
        detections += detect_body(resp["text"])
        if resp["status"] != 200:
            continue
        text = resp["text"]
        detections += detect_path(path, text)
        if path == "/robots.txt":
            detections += detect_robots(text)
        elif path in ("/package.json", "/composer.json"):
            detections += detect_manifest(path, text)
        elif path in ("/api/version", "/__version__", "/version.json"):
            detections += detect_version_endpoint(path, text)
        elif path == "/.well-known/security.txt":
            fields = _security_txt(text)
            if fields:
                extras["security_txt"] = fields
    if favicon is not None and favicon["status"] == 200 and favicon["content"]:
        extras["favicon_hash"] = favicon_hash(favicon["content"])
        detections += detect_favicon(favicon["content"])

    return {
        "url": url,
        "final_url": main["url"] if main else None,
        "status": main["status"] if main else None,
        "detections": dedup(detections),
        "probed": 1 + len(paths) + (1 if favicon_ok else 0),
        "skipped": skipped,
        "errors": errors,
        "extras": extras,
    }
