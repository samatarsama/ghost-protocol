"""Repeater endpoints: build / send / save / replay HTTP requests.

Prefix ``/api/repeater``. A send is scope-checked (out-of-scope targets are not
sent; the result carries ``error`` + ``scope_verdict="out_of_scope"``) and is
recorded both in the global audit Traffic log and in this module's own send
history.

    POST   /api/repeater/send                 request_dict (+save/save_name) -> send_result
    POST   /api/repeater/send/{request_id}     send a saved request
    POST   /api/repeater/requests              save / upsert a request
    GET    /api/repeater/requests              ?collection_id=&tag=&q=
    GET    /api/repeater/requests/{id}         detail + last few sends
    PATCH  /api/repeater/requests/{id}         update fields
    DELETE /api/repeater/requests/{id}
    GET    /api/repeater/sends                 ?request_id=&limit=
    GET    /api/repeater/sends/{id}
    POST   /api/repeater/import_curl           {curl} -> request_dict
    GET    /api/repeater/export_curl           ?request_id=   (or POST request_dict)
    POST   /api/repeater/export_curl           request_dict -> {curl}
    POST   /api/repeater/from_traffic          {traffic_id} -> request_dict
    POST   /api/repeater/collections           {name, description}
    GET    /api/repeater/collections
    DELETE /api/repeater/collections/{id}
    POST   /api/repeater/diff                  {a, b} -> side-by-side diff
"""
from __future__ import annotations

from typing import Any, List, Optional

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from modules.repeater import curl_io, diff_pair, sender, store

try:  # audit is optional -- degrade to a no-op decorator if absent
    from modules.audit import audit_command  # type: ignore
except Exception:  # noqa: BLE001
    def audit_command(*_a, **_k):  # type: ignore
        def _wrap(fn):
            return fn
        return _wrap

router = APIRouter(prefix="/api/repeater", tags=["repeater"])


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------
class RequestBody(BaseModel):
    id: Optional[str] = None
    collection_id: Optional[str] = None
    name: str = ""
    method: str = "GET"
    url: str = ""
    headers: List[Any] = []
    body: Optional[str] = None
    content_type: Optional[str] = None
    tags: List[str] = []
    notes: str = ""


class SendBody(RequestBody):
    save: bool = False
    save_name: Optional[str] = None
    follow_redirects: bool = True
    timeout: float = 30
    verify: bool = True


class PatchBody(BaseModel):
    collection_id: Optional[str] = None
    name: Optional[str] = None
    method: Optional[str] = None
    url: Optional[str] = None
    headers: Optional[List[Any]] = None
    body: Optional[str] = None
    content_type: Optional[str] = None
    tags: Optional[List[str]] = None
    notes: Optional[str] = None


class CurlBody(BaseModel):
    curl: str = ""


class TrafficBody(BaseModel):
    traffic_id: str


class CollectionBody(BaseModel):
    name: str = ""
    description: str = ""


class DiffBody(BaseModel):
    a: Any = None
    b: Any = None


# ---------------------------------------------------------------------------
# Send
# ---------------------------------------------------------------------------
def _request_fields(body: RequestBody) -> dict:
    data = body.model_dump()
    for drop in ("save", "save_name", "follow_redirects", "timeout", "verify"):
        data.pop(drop, None)
    return data


@router.post("/send")
@audit_command("repeater.send", target="url")
async def send(body: SendBody) -> dict:
    req = _request_fields(body)
    if body.save:
        if body.save_name and not req.get("name"):
            req["name"] = body.save_name
        req["id"] = store.add_request(req)
    result = await sender.send_request(
        req, follow_redirects=body.follow_redirects, timeout=body.timeout, verify=body.verify)
    return result


@router.post("/send/{request_id}")
@audit_command("repeater.send", target="request_id")
async def send_saved(request_id: str) -> dict:
    req = store.get_request(request_id)
    if req is None:
        raise HTTPException(status_code=404, detail=f"request {request_id!r} not found")
    return await sender.send_request(req)


# ---------------------------------------------------------------------------
# Requests
# ---------------------------------------------------------------------------
@router.post("/requests")
@audit_command("repeater.save", target="url")
def save_request(body: RequestBody) -> dict:
    rid = store.add_request(_request_fields(body))
    return {"ok": True, "id": rid, "request": store.get_request(rid)}


@router.get("/requests")
def get_requests(collection_id: Optional[str] = None, tag: Optional[str] = None,
                 q: Optional[str] = None) -> dict:
    items = store.list_requests(collection_id=collection_id, tag=tag, q=q)
    return {"requests": items, "count": len(items)}


@router.get("/requests/{request_id}")
def get_request_detail(request_id: str, sends: int = Query(5, ge=0, le=100)) -> dict:
    req = store.get_request(request_id)
    if req is None:
        raise HTTPException(status_code=404, detail=f"request {request_id!r} not found")
    return {"request": req, "sends": store.list_sends(request_id=request_id, limit=sends)}


@router.patch("/requests/{request_id}")
@audit_command("repeater.update", target="request_id")
def patch_request(request_id: str, body: PatchBody) -> dict:
    patch = {k: v for k, v in body.model_dump().items() if v is not None}
    try:
        rec = store.update_request(request_id, **patch)
    except store.NotFound:
        raise HTTPException(status_code=404, detail=f"request {request_id!r} not found")
    return {"ok": True, "request": rec}


@router.delete("/requests/{request_id}")
@audit_command("repeater.delete", target="request_id")
def remove_request(request_id: str) -> dict:
    ok = store.delete_request(request_id)
    if not ok:
        raise HTTPException(status_code=404, detail=f"request {request_id!r} not found")
    return {"ok": True, "deleted": request_id}


# ---------------------------------------------------------------------------
# Sends
# ---------------------------------------------------------------------------
@router.get("/sends")
def get_sends(request_id: Optional[str] = None, limit: int = Query(50, ge=1, le=500)) -> dict:
    items = store.list_sends(request_id=request_id, limit=limit)
    return {"sends": items, "count": len(items)}


@router.get("/sends/{send_id}")
def get_send_detail(send_id: str) -> dict:
    rec = store.get_send(send_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"send {send_id!r} not found")
    return rec


# ---------------------------------------------------------------------------
# curl import / export
# ---------------------------------------------------------------------------
@router.post("/import_curl")
def import_curl(body: CurlBody) -> dict:
    if not body.curl.strip():
        raise HTTPException(status_code=400, detail="empty curl string")
    return curl_io.curl_to_request(body.curl)


@router.get("/export_curl")
def export_curl_get(request_id: str = Query(...)) -> dict:
    req = store.get_request(request_id)
    if req is None:
        raise HTTPException(status_code=404, detail=f"request {request_id!r} not found")
    return {"curl": curl_io.request_to_curl(req)}


@router.post("/export_curl")
def export_curl_post(body: RequestBody) -> dict:
    return {"curl": curl_io.request_to_curl(_request_fields(body))}


# ---------------------------------------------------------------------------
# from traffic log
# ---------------------------------------------------------------------------
@router.post("/from_traffic")
def from_traffic(body: TrafficBody) -> dict:
    """Materialise a request dict from an audit Traffic record (not saved)."""
    try:
        from modules.audit import stores as audit_stores  # type: ignore
    except Exception:  # noqa: BLE001
        raise HTTPException(status_code=503, detail="audit module not available")
    rec = audit_stores.traffic_store().get(body.traffic_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"traffic record {body.traffic_id!r} not found")
    headers = rec.get("req_headers") or {}
    req = {
        "method": rec.get("method") or "GET",
        "url": rec.get("url") or "",
        "headers": list(headers.items()) if isinstance(headers, dict) else headers,
        "body": rec.get("req_body"),
        "content_type": rec.get("content_type"),
        "notes": f"Imported from traffic record {body.traffic_id}",
    }
    return {
        "request": store.normalize_request(req),
        "note": "Redacted values (<redacted:N bytes>) come from the audit log; "
                "replace them with real values before sending.",
    }


# ---------------------------------------------------------------------------
# collections
# ---------------------------------------------------------------------------
@router.post("/collections")
@audit_command("repeater.collection.create", target="name")
def create_collection(body: CollectionBody) -> dict:
    cid = store.add_collection(body.model_dump())
    return {"ok": True, "id": cid, "collections": store.list_collections()}


@router.get("/collections")
def get_collections() -> dict:
    items = store.list_collections()
    return {"collections": items, "count": len(items)}


@router.delete("/collections/{collection_id}")
@audit_command("repeater.collection.delete", target="collection_id")
def remove_collection(collection_id: str) -> dict:
    ok = store.delete_collection(collection_id)
    if not ok:
        raise HTTPException(status_code=404, detail=f"collection {collection_id!r} not found")
    return {"ok": True, "deleted": collection_id, "note": "requests were orphaned, not deleted"}


# ---------------------------------------------------------------------------
# diff
# ---------------------------------------------------------------------------
def _resolve_diff_side(side: Any) -> dict:
    """A diff side is a request/response dict, or an id string. ``req_*`` ids
    resolve to the saved request; ``send_*`` ids to that send's response."""
    if isinstance(side, dict):
        return side
    if isinstance(side, str):
        if side.startswith("req_"):
            rec = store.get_request(side)
            if rec is None:
                raise HTTPException(status_code=404, detail=f"request {side!r} not found")
            return rec
        if side.startswith("send_"):
            rec = store.get_send(side)
            if rec is None:
                raise HTTPException(status_code=404, detail=f"send {side!r} not found")
            return rec.get("response") or {}
        raise HTTPException(status_code=400, detail=f"unknown id {side!r} (expected req_* or send_*)")
    raise HTTPException(status_code=400, detail="diff side must be an object or an id string")


@router.post("/diff")
def diff(body: DiffBody) -> dict:
    a = _resolve_diff_side(body.a)
    b = _resolve_diff_side(body.b)
    return diff_pair(a, b)
