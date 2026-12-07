"""Indexer: turn one fetched response into a stored, searchable page record.

Thin coordination only: pick a parser by content type, normalise, classify,
write the page, its links, its metadata, and a snapshot when content changed.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from . import parser
from .crawler import FetchedResponse, canonicalize_url, url_host
from .store import DOCUMENT_EXTENSIONS, DOCUMENT_TYPE_HINTS, PREVIEW_CHARS, Store, now_iso

_LOGIN_URL_RE = re.compile(
    r"(^|[/._?=&-])(login|log-in|logon|signin|sign-in|sso|auth|oauth2?|saml|authorize|authenticate)"
    r"([/._?=&-]|$)", re.I)
_API_TITLE_RE = re.compile(r"swagger|openapi|redoc|graphi?ql|api (reference|documentation|docs)", re.I)
_DOC_PATH_RE = re.compile(r"(^|/)(docs?|documentation|manual|guide|help|wiki|kb)(/|$)", re.I)
_STATIC_TYPES = ("text/css", "javascript", "font/", "application/wasm")
_STATIC_EXT = (".css", ".js", ".mjs", ".map", ".woff", ".woff2", ".ttf", ".eot", ".ico")


def is_document(content_type: str, path: str) -> bool:
    ct = (content_type or "").lower()
    return any(h in ct for h in DOCUMENT_TYPE_HINTS) or path.lower().endswith(DOCUMENT_EXTENSIONS)


def looks_like_login_url(url: Optional[str]) -> bool:
    if not url:
        return False
    parts = urlsplit(url)
    return bool(_LOGIN_URL_RE.search(parts.path + ("?" + parts.query if parts.query else "")))


def classify(url: str, content_type: str, title: str = "", forms: Optional[List[dict]] = None) -> str:
    """Heuristic category: documentation|api|login|form|static|media|other."""
    forms = forms or []
    ct = (content_type or "").lower()
    path = urlsplit(url).path
    if any(f.get("has_password") for f in forms):
        return "login"
    if "/api/" in path.lower() + "/" or _API_TITLE_RE.search(title or "") \
            or re.search(r"(swagger|openapi)[^/]*\.(json|ya?ml)$", path, re.I):
        return "api"
    if is_document(ct, path):
        return "documentation"
    if ct.startswith(("image/", "video/", "audio/")):
        return "media"
    if any(t in ct for t in _STATIC_TYPES) or path.lower().endswith(_STATIC_EXT):
        return "static"
    if ct.startswith("application/json"):
        return "api"
    if forms:
        return "form"
    if _DOC_PATH_RE.search(path):
        return "documentation"
    return "other"


def auth_required(status_code: int, location: Optional[str], forms: Optional[List[dict]] = None) -> bool:
    """401/403, a redirect to a login-looking URL, or a page with a login form."""
    if status_code in (401, 403):
        return True
    if 300 <= status_code < 400 and looks_like_login_url(location):
        return True
    return any(f.get("has_password") for f in forms or [])


async def index_page(response: FetchedResponse, url: str, *, store: Optional[Store] = None,
                     source: str = "link") -> dict:
    """Parse ``response`` and store it.

    Returns ``{"page": <page record>, "changed": bool, "links": [...], "nofollow": bool}``.
    ``changed`` is True when the content hash is new or differs from the stored
    one; only then is a snapshot written. Unchanged pages just get
    ``last_seen_at`` refreshed.
    """
    own = store is None
    if own:
        store = Store()
    assert store is not None
    try:
        return _index(response, canonicalize_url(url) or url, store, source)
    finally:
        if own:
            store.close()


def _index(resp: FetchedResponse, url: str, store: Store, source: str) -> dict:
    ct = resp.content_type or "application/octet-stream"
    parsed: Dict[str, Any] = {"title": "", "text": "", "links": [], "meta": {}, "forms": []}
    meta: Dict[str, Any] = {}
    if resp.body_fetched and resp.body:
        if ct.startswith(("text/html", "application/xhtml")):
            parsed.update(parser.extract_html(resp.body, url, resp.charset))
            meta.update({"meta." + k: v for k, v in parsed["meta"].items()})
        elif "pdf" in ct or resp.body[:5] == b"%PDF-":
            out = parser.extract_pdf(resp.body)
            parsed.update(title=out["title"], text=out["text"])
            meta.update({"pdf." + k: v for k, v in out["metadata"].items()})
        elif "json" in ct:
            out = parser.extract_json(resp.body, resp.charset)
            parsed.update(title=out.get("title", ""), text=out["text"])
            meta.update({"json." + k: v for k, v in out["metadata"].items()})
        else:
            parsed.update(parser.extract_plain(resp.body, resp.charset))

    forms = parsed["forms"]
    if forms:
        meta["forms"] = forms
    if resp.truncated:
        meta["body_truncated"] = True
    if not resp.body_fetched:
        meta["body_fetched"] = False       # metadata-only record (type not downloaded)
    if resp.location:
        meta["redirect_location"] = resp.location

    host = url_host(url)
    links: List[dict] = []
    stored_links = []
    internal = external = 0
    seen = set()
    for link in parsed["links"]:
        dst = canonicalize_url(link["url"])
        if not dst or dst == url or dst in seen:
            continue
        seen.add(dst)
        if link["kind"] == "resource":
            rel = "resource"
        elif url_host(dst) == host:
            rel = "internal"
            internal += 1
        else:
            rel = "external"
            external += 1
        links.append({"url": dst, "anchor_text": link.get("anchor_text", ""),
                      "kind": link["kind"], "rel": rel, "nofollow": link.get("nofollow", False)})
        stored_links.append((dst, rel, link.get("anchor_text", "")))

    text = parsed["text"]
    # Hash covers the title too, so a title-only edit still counts as a change.
    # Records without a downloaded body hash their type + size instead.
    if resp.body_fetched:
        chash = parser.content_hash((parsed["title"] + "\n" + text) if parsed["title"] else text)
    else:
        chash = parser.content_hash(f"{resp.status_code} {ct} {resp.body_size} {resp.location or ''}")
    parts = urlsplit(url)
    now = now_iso()
    page = {
        "url": url,
        "host": host,
        "path": parts.path or "/",
        "status_code": resp.status_code,
        "title": parsed["title"],
        "content_type": ct,
        "content_hash": chash,
        "body_size": resp.body_size,
        "text_content": text,
        "content_preview": text[:PREVIEW_CHARS],
        "category": classify(url, ct, parsed["title"], forms),
        "authentication_required": auth_required(resp.status_code, resp.location, forms),
        "source": source,
        "discovered_at": now,
        "indexed_at": now,
        "last_seen_at": now,
        "internal_links": internal,
        "external_links": external,
        "headers": resp.headers,
    }
    changed = store.upsert_page(page)
    if changed:
        store.replace_links(url, stored_links)
        store.set_metadata(url, meta)
        store.add_snapshot(url, chash, resp.body_size, parsed["title"], text, captured_at=now)
    robots_meta = (parsed["meta"].get("robots") or "").lower()
    record = store.get_page(url) or page
    record.pop("text_content", None)
    return {"page": record, "changed": changed, "links": links,
            "nofollow": "nofollow" in robots_meta or "none" in robots_meta.split(",")}
