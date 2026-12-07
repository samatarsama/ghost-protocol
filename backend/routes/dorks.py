"""FastAPI router for the curated dork catalog (Dorks tab).

Mounted at /api/dorks/*. This never fetches anything: it only builds query
strings and search-engine URLs. When a domain is supplied it is scope-checked
exactly like /api/recon/dorks; targetless dorks (requires_target=false) are
always allowed.
"""
from __future__ import annotations

import html
import urllib.parse
from typing import Literal, Optional

from fastapi import APIRouter, Query
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

try:
    import scope as scope_mod
except ImportError:  # app started from the recon_suite root
    from backend import scope as scope_mod  # type: ignore

try:
    from modules.recon import dork_catalog
except ImportError:
    from backend.modules.recon import dork_catalog  # type: ignore

router = APIRouter(prefix="/api/dorks", tags=["dorks"])


# ---------------------------------------------------------------------------
# Scope enforcement (mirrors /api/recon/dorks: refuse out-of-scope domains)
# ---------------------------------------------------------------------------
class OutOfScope(Exception):
    pass


def _check_domain_scope(domain: Optional[str]) -> None:
    """Raise OutOfScope if a (non-empty) domain is not in the current scope.

    No domain -> nothing to check (targetless / raw-template builds are fine).
    """
    if not domain:
        return
    host = str(domain).strip()
    if not host:
        return
    scope = scope_mod.get_current_scope()
    try:
        scope_mod.require_in_scope(scope, host=host)
    except scope_mod.ScopeViolation as e:
        raise OutOfScope(str(e)) from e
    except Exception as e:  # fail closed on any scope error
        raise OutOfScope(str(e) or f"host {host!r} is out of scope") from e


def _err(status, error, detail):
    return JSONResponse(status_code=status, content={"error": error, "detail": str(detail)})


# ---------------------------------------------------------------------------
# Request bodies
# ---------------------------------------------------------------------------
class BuildBody(BaseModel):
    ids: list[str] = Field(default_factory=list)
    domain: Optional[str] = None
    engine: Literal["google", "bing", "both"] = "both"
    target: Optional[str] = None


class BuildCategoryBody(BaseModel):
    category: str
    domain: Optional[str] = None
    engine: Literal["google", "bing", "both"] = "both"
    target: Optional[str] = None


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------
@router.get("/categories")
def categories() -> list[dict]:
    return dork_catalog.list_categories()


@router.get("/tags")
def tags() -> dict:
    return {"tags": dork_catalog.all_tags()}


@router.get("/search")
def search(
    q: str = Query("", description="substring query"),
    category: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    tag: Optional[list[str]] = Query(None, description="repeatable tag filter"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
) -> dict:
    results = dork_catalog.search_dorks(q, category=category, severity=severity, tags=tag)
    total = len(results)
    start = (page - 1) * page_size
    page_items = results[start:start + page_size]
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": (total + page_size - 1) // page_size if page_size else 1,
        "results": page_items,
    }


@router.get("/export", response_model=None)
def export(domain: Optional[str] = Query(None),
           category: Optional[str] = Query(None),
           ids: Optional[str] = Query(None, description="comma-separated dork ids"),
           engine: Literal["google", "bing", "both"] = Query("both"),
           target: Optional[str] = Query(None),
           format: Literal["html", "txt"] = Query("html")) -> Response:
    id_list = [s.strip() for s in ids.split(",") if s.strip()] if ids else []
    try:
        _check_domain_scope(domain)
        items = _collect_for_export(domain, category, id_list, engine, target)
    except OutOfScope as e:
        return _err(403, "out_of_scope", e)
    except ValueError as e:
        return _err(400, "bad_request", e)

    stem = (domain or "dorks").replace(".", "_")
    if format == "txt":
        content = _export_txt(domain, items)
        return PlainTextResponse(content, headers={
            "Content-Disposition": f'attachment; filename="dorks_{stem}.txt"'})
    content = _export_html(domain, items)
    return Response(content, media_type="text/html", headers={
        "Content-Disposition": f'attachment; filename="dorks_{stem}.html"'})


@router.get("/{dork_id}", response_model=None)
def get_one(dork_id: str, domain: Optional[str] = Query(None),
            engine: Literal["google", "bing", "both"] = Query("both"),
            target: Optional[str] = Query(None)) -> JSONResponse | dict:
    dork = dork_catalog.get_dork(dork_id)
    if dork is None:
        return _err(404, "not_found", f"no dork with id {dork_id!r}")
    try:
        if dork["requires_target"]:
            _check_domain_scope(domain)
        queries = dork_catalog.build_queries(dork_id, domain, engine, target)
    except OutOfScope as e:
        return _err(403, "out_of_scope", e)
    except ValueError as e:
        return _err(400, "bad_request", e)
    return {**dork, "queries": queries}


@router.post("/build", response_model=None)
def build(body: BuildBody) -> JSONResponse | dict:
    try:
        _check_domain_scope(body.domain)
        items = dork_catalog.build_many(body.ids, body.domain, body.engine, body.target)
    except OutOfScope as e:
        return _err(403, "out_of_scope", e)
    except ValueError as e:
        return _err(400, "bad_request", e)
    return {"count": len(items), "domain": body.domain, "engine": body.engine, "items": items}


@router.post("/build_category", response_model=None)
def build_category(body: BuildCategoryBody) -> JSONResponse | dict:
    try:
        _check_domain_scope(body.domain)
        items = dork_catalog.build_all(body.category, body.domain, body.engine, body.target)
    except OutOfScope as e:
        return _err(403, "out_of_scope", e)
    except ValueError as e:
        return _err(400, "bad_request", e)
    return {"count": len(items), "category": body.category, "domain": body.domain,
            "engine": body.engine, "items": items}


# ---------------------------------------------------------------------------
# Export (downloadable file of clickable dork URLs)
# ---------------------------------------------------------------------------
def _collect_for_export(domain, category, ids, engine, target):
    if ids:
        items = dork_catalog.build_many(ids, domain, engine, target)
    elif category:
        items = dork_catalog.build_all(category, domain, engine, target)
    else:
        # everything (optionally all categories)
        items = []
        for cat in dork_catalog.CATEGORY_META:
            items.extend(dork_catalog.build_all(cat, domain, engine, target))
    return items


def _export_txt(domain, items) -> str:
    lines = [f"# Dorks for {domain or '{d}'}, generated by recon_suite",
             "# Only use against targets you own or are authorized to test.", ""]
    for it in items:
        lines.append(f"[{it['severity'].upper()}] {it['title']}  ({it['id']})")
        for q in it["queries"]:
            lines.append(f"  {q['engine_name']}: {q['query']}")
            if q["url"]:
                lines.append(f"    {q['url']}")
        lines.append("")
    return "\n".join(lines)


def _export_html(domain, items) -> str:
    rows = []
    for it in items:
        links = []
        for q in it["queries"]:
            if q["url"]:
                links.append(
                    '<a href="{u}" target="_blank" rel="noopener noreferrer">{e}</a>'
                    '<code>{query}</code>'.format(
                        u=html.escape(q["url"], quote=True),
                        e=html.escape(q["engine_name"]),
                        query=html.escape(q["query"])))
            else:
                links.append('<span class="noq">{e} (needs target)</span>'
                             '<code>{query}</code>'.format(
                                 e=html.escape(q["engine_name"]),
                                 query=html.escape(q["query"])))
        tags = " ".join(f'<em>{html.escape(t)}</em>' for t in it["tags"])
        rows.append(
            '<li><div class="hd"><span class="sev sev-{sev}">{sev}</span> '
            '<b>{title}</b> <span class="tags">{tags}</span></div>'
            '<p>{desc}</p>{links}</li>'.format(
                sev=html.escape(it["severity"]),
                title=html.escape(it["title"]),
                tags=tags,
                desc=html.escape(it["description"]),
                links="".join(links)))
    body = "\n".join(rows)
    dom = html.escape(domain or "{d}")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dorks for {dom}</title>
<style>
:root{{color-scheme:light dark}}
body{{font:15px/1.5 system-ui,sans-serif;max-width:52rem;margin:0 auto;padding:1.25rem}}
h1{{font-size:1.3rem}} ul{{list-style:none;padding:0}}
li{{padding:.9rem 0;border-bottom:1px solid #8884}}
.hd{{display:flex;gap:.5rem;align-items:center;flex-wrap:wrap}}
.tags em{{font-style:normal;font-size:.72rem;opacity:.65;border:1px solid #8886;border-radius:4px;padding:0 .3rem;margin-right:.2rem}}
p{{margin:.3rem 0;opacity:.8;font-size:.86rem}}
a,.noq{{display:block;text-decoration:none;margin-top:.35rem;font-weight:600}}
.noq{{opacity:.55;font-weight:400}}
code{{display:block;font-size:.78rem;opacity:.7;word-break:break-word;font-weight:400}}
.sev{{font-size:.65rem;text-transform:uppercase;font-weight:700;padding:1px 6px;border-radius:4px;color:#fff}}
.sev-info{{background:#8b949e}}.sev-low{{background:#58a6ff}}
.sev-medium{{background:#d29922;color:#111}}.sev-high{{background:#ff7b4a}}
</style></head><body>
<h1>Dorks for {dom}</h1>
<p>Click a link to run the search in your browser. Only use against targets you own or are authorized to test.</p>
<ul>
{body}
</ul>
</body></html>
"""


# (export endpoint is registered above get_one so it is not shadowed by
#  the /{dork_id} catch-all route)
