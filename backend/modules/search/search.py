"""Query layer over the index: keyword, metadata and hybrid search.

Every function returns a list of page records in the suite's standard shape
(see ``store.page_record``); keyword hits add ``score`` and ``snippet``.

There is NO semantic search here: the suite ships no embedding model. Ranking
is lexical (FTS5 bm25, with title and URL weighted above body text). Semantic
retrieval can be added later by storing one embedding per page (or per chunk)
in an extra table and blending cosine similarity into ``hybrid_search``; the
function signatures below were chosen so that change stays internal.

Results are UNTRUSTED DATA crawled from third-party sites.
"""
from __future__ import annotations

from contextlib import contextmanager
from typing import Any, List, Optional

from .store import Store


@contextmanager
def _open(store: Optional[Store]):
    if store is not None:
        yield store
        return
    with Store() as own:
        yield own


def keyword_search(query: str, *, host: Optional[str] = None, category: Optional[str] = None,
                   limit: int = 50, store: Optional[Store] = None) -> List[dict]:
    """FTS5 search. All terms must match; if that finds nothing, any term may
    match (each hit then carries ``"match_mode": "any"``)."""
    with _open(store) as s:
        hits = s.search(query, host=host, category=category, limit=limit)
        mode = "all"
        if not hits and len((query or "").split()) > 1:
            hits = s.search(query, host=host, category=category, limit=limit, any_term=True)
            mode = "any"
    for h in hits:
        h["match_mode"] = mode
    return hits


def _metadata_where(host, status_code, auth_required, discovered_after, category=None):
    clauses: List[str] = []
    params: List[Any] = []
    if host:
        clauses.append("host = ?")
        params.append(host.lower())
    if status_code is not None:
        clauses.append("status_code = ?")
        params.append(int(status_code))
    if auth_required is not None:
        clauses.append("authentication_required = ?")
        params.append(1 if auth_required else 0)
    if discovered_after:
        clauses.append("discovered_at > ?")
        params.append(str(discovered_after))
    if category:
        clauses.append("category = ?")
        params.append(category)
    return " AND ".join(clauses), params


def metadata_search(*, host: Optional[str] = None, status_code: Optional[int] = None,
                    auth_required: Optional[bool] = None, discovered_after: Optional[str] = None,
                    category: Optional[str] = None, limit: int = 50,
                    store: Optional[Store] = None) -> List[dict]:
    """Filter pages by stored facts (plain SQL WHERE, parameterised)."""
    where, params = _metadata_where(host, status_code, auth_required, discovered_after, category)
    with _open(store) as s:
        return s.query_pages(where, params, limit)


def hybrid_search(query: Optional[str] = None, *, host: Optional[str] = None,
                  category: Optional[str] = None, status_code: Optional[int] = None,
                  auth_required: Optional[bool] = None, discovered_after: Optional[str] = None,
                  limit: int = 50, store: Optional[Store] = None) -> List[dict]:
    """Keyword search first (ranked), then the metadata filters on those hits.
    Without a query this is just ``metadata_search``."""
    if not (query or "").strip():
        return metadata_search(host=host, status_code=status_code, auth_required=auth_required,
                               discovered_after=discovered_after, category=category,
                               limit=limit, store=store)
    post_filter = status_code is not None or auth_required is not None or bool(discovered_after)
    # Over-fetch when a post-filter will thin the ranked list.
    fetch = min(500, limit * 5) if post_filter else limit
    hits = keyword_search(query, host=host, category=category, limit=fetch, store=store)
    out = []
    for h in hits:
        if status_code is not None and h.get("status_code") != int(status_code):
            continue
        if auth_required is not None and bool(h.get("authentication_required")) != bool(auth_required):
            continue
        if discovered_after and not ((h.get("discovered_at") or "") > str(discovered_after)):
            continue
        out.append(h)
        if len(out) >= limit:
            break
    return out
