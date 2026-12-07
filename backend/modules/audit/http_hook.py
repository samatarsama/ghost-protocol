"""httpx instrumentation that feeds the Traffic store.

Preferred usage for new code -- build clients through the factory::

    from modules.audit.http_hook import instrumented_client

    async with instrumented_client("sqli_scanner", timeout=10.0) as client:
        await client.get(url, headers={"x-recon-scope-verdict": "in_scope"})

Existing clients can be hooked in place with ``install(client, "crawler")``.
For code that cannot be edited there is ``install_global()``, which patches
``httpx.AsyncClient.__init__`` so every client created afterwards is hooked and
labelled from the calling module (see ``SOURCE_HINTS``).

Guarantees
----------
* Additive: user-supplied event hooks are kept; ours are appended.
* Fail-safe: every audit code path is wrapped -- an error in the hook or in the
  store is printed to stderr and never reaches the caller.
* Non-intrusive: the response body is *not* read by the hook. Bytes are counted
  as the caller consumes the stream, and the record is written when the
  response is closed (which httpx does automatically after ``.read()``).

Control headers (read, then stripped *before* the request is sent)
-----------------------------------------------------------------
``x-recon-scope-verdict``  in_scope | out_of_scope | bypass_on | no_scope_check
``x-recon-audit-source``   per-request override of the client's source label
"""
from __future__ import annotations

import os
import sys
import time
from typing import Any, Callable, Dict, Optional

import httpx

from .models import SCOPE_VERDICTS, TrafficRecord, now_iso
from .stores import redact, redact_url, safe_write

VERDICT_HEADER = "x-recon-scope-verdict"
SOURCE_HEADER = "x-recon-audit-source"
_EXT_KEY = "recon_audit"
_FLAG = "_recon_audit_source"

# Sources that talk to third-party / internal APIs rather than to a target: a
# scope verdict would be meaningless, so they default to "no_scope_check".
NO_SCOPE_SOURCES = frozenset({"shodan_client", "cve_lookup", "llm", "reports_push", "mcp_client"})

# (substring of the creating module's __name__, source label) -- first hit wins.
SOURCE_HINTS = (
    ("search.crawler", "crawler"),
    ("shodan_client", "shodan_client"),
    ("cve_db", "cve_lookup"),
    ("version_scanner", "versions"),
    ("routes.versions", "reports_push"),
    ("owasp", "owasp"),
    ("recon.orchestrator", "reports_push"),
    ("routes.scanners", "reports_push"),
    ("routes.fuzzer", "reports_push"),
    ("mcp_tools", "mcp_client"),
    ("sqli", "sqli_scanner"),
    ("xss", "xss_scanner"),
    ("fuzzer", "fuzzer"),
    ("portscan", "portscan"),
    ("port_scanner", "portscan"),
)


def _log(msg: str) -> None:
    print(f"[audit.http_hook] {msg}", file=sys.stderr)


def _capture_body() -> bool:
    return os.environ.get("RECON_AUDIT_CAPTURE_BODY", "1") not in ("0", "false", "False", "")


def _capture_headers() -> bool:
    return os.environ.get("RECON_AUDIT_CAPTURE_HEADERS", "1") not in ("0", "false", "False", "")


# ---------------------------------------------------------------------------
# Scope verdict
# ---------------------------------------------------------------------------
def _scope_state(url: httpx.URL) -> tuple:
    """Return (bypass_enabled, scope_match). ``scope_match`` is None when no
    scope is loaded, else whether the URL prefix or host matches it."""
    try:
        import scope as scope_mod  # lazy: backend/scope.py; absent in bare unit tests
    except Exception:  # noqa: BLE001
        return False, None
    try:
        bypass = bool(scope_mod.get_bypass_info().get("enabled"))
    except Exception:  # noqa: BLE001
        bypass = False
    match: Optional[bool] = None
    try:
        sc = scope_mod.get_current_scope()
        if sc is not None:
            match = bool(scope_mod.check_url(sc, str(url)) or scope_mod.check_host(sc, url.host))
    except Exception:  # noqa: BLE001
        match = None
    return bypass, match


def _is_internal(url: httpx.URL) -> bool:
    """True for loopback calls to the suite's own API (same PORT as the backend)."""
    try:
        own_port = int(os.environ.get("PORT") or 8900)
    except ValueError:
        own_port = 8900
    return (url.host in ("127.0.0.1", "localhost", "::1") and url.port == own_port
            and url.path.startswith("/api/"))


def resolve_verdict(header_value: Optional[str], source: str, bypass: bool,
                    default_verdict: Optional[str] = None) -> str:
    """Verdict precedence: explicit header > bypass > per-client default >
    third-party source ("no_scope_check") > "in_scope" (ASSUMED, not verified)."""
    hv = (header_value or "").strip().lower()
    if hv in SCOPE_VERDICTS:
        return hv
    if bypass:
        return "bypass_on"
    if default_verdict in SCOPE_VERDICTS:
        return default_verdict  # type: ignore[return-value]
    if source in NO_SCOPE_SOURCES:
        return "no_scope_check"
    return "in_scope"


# ---------------------------------------------------------------------------
# Core (shared by the sync and async hooks)
# ---------------------------------------------------------------------------
def _begin(request: httpx.Request, source: str, default_verdict: Optional[str]) -> None:
    verdict_hdr = request.headers.get(VERDICT_HEADER)
    source_hdr = request.headers.get(SOURCE_HEADER)
    # Strip the control headers so they never reach the target.
    for h in (VERDICT_HEADER, SOURCE_HEADER):
        if h in request.headers:
            del request.headers[h]
    src = (source_hdr or source or "other").strip() or "other"
    if not source_hdr and _is_internal(request.url):
        src = "reports_push"       # the suite calling its own API (finding pushes)
    bypass, match = _scope_state(request.url)
    request.extensions[_EXT_KEY] = {
        "t0": time.monotonic(),
        "at": now_iso(),
        "source": src,
        "verdict": resolve_verdict(verdict_hdr, src, bypass, default_verdict),
        "scope_match": match,
        "done": False,
    }


def _req_body(request: httpx.Request) -> Optional[bytes]:
    try:
        return request.content  # raises RequestNotRead for streaming uploads
    except Exception:  # noqa: BLE001
        return None


def _finish(request: httpx.Request, response: Optional[httpx.Response], *,
            resp_bytes: int = 0, error: Optional[str] = None,
            fallback_source: str = "other") -> None:
    """Build and write one TrafficRecord. Never raises."""
    try:
        state = request.extensions.get(_EXT_KEY)
        if state is None:  # request hook never ran (e.g. failure before the first hop)
            bypass, match = _scope_state(request.url)
            state = {"t0": None, "at": now_iso(), "source": fallback_source,
                     "verdict": resolve_verdict(None, fallback_source, bypass), "scope_match": match,
                     "done": False}
            request.extensions[_EXT_KEY] = state
        if state["done"]:
            return
        state["done"] = True

        body = _req_body(request)
        try:
            req_bytes = int(request.headers.get("content-length") or (len(body) if body else 0))
        except ValueError:
            req_bytes = len(body) if body else 0
        if response is not None and not resp_bytes:
            try:
                resp_bytes = int(response.headers.get("content-length") or 0)
            except ValueError:
                resp_bytes = 0

        rec = TrafficRecord(
            at=state["at"],
            source=state["source"],
            method=request.method,
            url=redact_url(str(request.url)),
            status_code=response.status_code if response is not None else None,
            duration_ms=int((time.monotonic() - state["t0"]) * 1000) if state["t0"] else 0,
            req_bytes=req_bytes,
            resp_bytes=int(resp_bytes or 0),
            scope_verdict=state["verdict"],
            scope_match=state["scope_match"],
            error=redact_url(error)[:1000] if error else None,
            content_type=response.headers.get("content-type") if response is not None else None,
            user_agent=request.headers.get("user-agent"),
        )
        if _capture_headers():
            rec.req_headers = redact(dict(request.headers.items()))
            if response is not None:
                rec.resp_headers = redact(dict(response.headers.items()))
        if _capture_body() and body:
            rec.req_body = body.decode("utf-8", "replace")
        safe_write("traffic", rec)
    except Exception as exc:  # noqa: BLE001
        _log(f"failed to record traffic: {exc!r}")


class _CountingAsyncStream(httpx.AsyncByteStream):
    """Pass-through wrapper: counts wire bytes, reports once on close."""

    def __init__(self, inner: Any, done: Callable[[int, Optional[str]], None]):
        self._inner = inner
        self._done = done
        self._n = 0
        self._err: Optional[str] = None
        self._closed = False

    async def __aiter__(self):
        try:
            async for chunk in self._inner:
                self._n += len(chunk)
                yield chunk
        except GeneratorExit:
            raise
        except BaseException as exc:
            self._err = f"{type(exc).__name__}: {exc}"
            raise

    async def aclose(self) -> None:
        try:
            await self._inner.aclose()
        finally:
            if not self._closed:
                self._closed = True
                self._done(self._n, self._err)


class _CountingSyncStream(httpx.SyncByteStream):
    def __init__(self, inner: Any, done: Callable[[int, Optional[str]], None]):
        self._inner = inner
        self._done = done
        self._n = 0
        self._err: Optional[str] = None
        self._closed = False

    def __iter__(self):
        try:
            for chunk in self._inner:
                self._n += len(chunk)
                yield chunk
        except GeneratorExit:
            raise
        except BaseException as exc:
            self._err = f"{type(exc).__name__}: {exc}"
            raise

    def close(self) -> None:
        try:
            self._inner.close()
        finally:
            if not self._closed:
                self._closed = True
                self._done(self._n, self._err)


def _wrap_response(response: httpx.Response, source: str, is_async: bool) -> None:
    request = response.request

    def done(n: int, err: Optional[str]) -> None:
        _finish(request, response, resp_bytes=n, error=err, fallback_source=source)

    if getattr(response, "is_closed", False) or getattr(response, "is_stream_consumed", False):
        done(len(getattr(response, "_content", b"") or b""), None)
        return
    cls = _CountingAsyncStream if is_async else _CountingSyncStream
    response.stream = cls(response.stream, done)


def _failed(exc: BaseException, request: Any, source: str) -> None:
    try:
        req = getattr(exc, "_request", None) or request
        if not isinstance(req, httpx.Request):
            return
        _finish(req, None, error=f"{type(exc).__name__}: {exc}", fallback_source=source)
    except Exception as inner:  # noqa: BLE001
        _log(f"failed to record request failure: {inner!r}")


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def install(client: Any, source: str = "other", *, default_verdict: Optional[str] = None) -> Any:
    """Attach audit hooks to an existing ``httpx.AsyncClient`` (or ``httpx.Client``).

    Adds one request hook + one response hook to ``client.event_hooks`` (existing
    hooks are preserved) and wraps ``client.send`` so transport failures
    (connect errors, timeouts), which never reach a response hook, are recorded
    with ``status_code=None`` and ``error`` set. Idempotent: calling it again
    only updates the source label. Returns the same client.
    """
    try:
        if getattr(client, _FLAG, None) is not None:
            setattr(client, _FLAG, {"source": source, "default_verdict": default_verdict})
            return client
        cfg: Dict[str, Any] = {"source": source, "default_verdict": default_verdict}
        is_async = isinstance(client, httpx.AsyncClient)
        if not is_async and not isinstance(client, httpx.Client):
            raise TypeError(f"cannot instrument {type(client).__name__}")

        def begin(request: httpx.Request) -> None:
            try:
                live = getattr(client, _FLAG, cfg)
                _begin(request, live["source"], live["default_verdict"])
            except Exception as exc:  # noqa: BLE001
                _log(f"request hook error: {exc!r}")

        def end(response: httpx.Response) -> None:
            try:
                _wrap_response(response, getattr(client, _FLAG, cfg)["source"], is_async)
            except Exception as exc:  # noqa: BLE001
                _log(f"response hook error: {exc!r}")

        orig_send = client.send
        if is_async:
            async def on_request(request: httpx.Request) -> None:
                begin(request)

            async def on_response(response: httpx.Response) -> None:
                end(response)

            async def send(request, *args, **kwargs):  # type: ignore[no-untyped-def]
                try:
                    return await orig_send(request, *args, **kwargs)
                except Exception as exc:
                    _failed(exc, request, getattr(client, _FLAG, cfg)["source"])
                    raise
        else:
            def on_request(request: httpx.Request) -> None:  # type: ignore[misc]
                begin(request)

            def on_response(response: httpx.Response) -> None:  # type: ignore[misc]
                end(response)

            def send(request, *args, **kwargs):  # type: ignore[no-untyped-def,misc]
                try:
                    return orig_send(request, *args, **kwargs)
                except Exception as exc:
                    _failed(exc, request, getattr(client, _FLAG, cfg)["source"])
                    raise

        hooks = client.event_hooks
        hooks["request"] = list(hooks.get("request", [])) + [on_request]
        hooks["response"] = list(hooks.get("response", [])) + [on_response]
        client.event_hooks = hooks
        client.send = send  # instance attribute shadows the bound method
        setattr(client, _FLAG, cfg)
    except Exception as exc:  # noqa: BLE001
        _log(f"install failed (client left untouched): {exc!r}")
    return client


def instrumented_client(source: str, *, default_verdict: Optional[str] = None,
                        **client_kwargs: Any) -> httpx.AsyncClient:
    """Factory: an ``httpx.AsyncClient(**client_kwargs)`` that is already hooked.

    This is the preferred way to construct clients in the suite going forward.
    """
    client = httpx.AsyncClient(**client_kwargs)
    return install(client, source, default_verdict=default_verdict)


# ---------------------------------------------------------------------------
# Optional process-wide auto-instrumentation
# ---------------------------------------------------------------------------
_orig_async_init: Optional[Callable[..., None]] = None


def infer_source(start_depth: int = 2) -> str:
    """Label a client from the module that is constructing it."""
    try:
        frame = sys._getframe(start_depth)
    except ValueError:
        return "other"
    hops = 0
    while frame is not None and hops < 25:
        name = str(frame.f_globals.get("__name__", ""))
        if not (name.startswith("httpx") or name.startswith("modules.audit") or ".audit." in name):
            if name == "llm" or name.endswith(".llm"):
                return "llm"
            for needle, label in SOURCE_HINTS:
                if needle in name:
                    return label
        frame = frame.f_back
        hops += 1
    return "other"


def install_global() -> bool:
    """Hook every ``httpx.AsyncClient`` created from now on (idempotent).

    Lets the Traffic stream cover modules that still build their own clients.
    Returns True when the patch is (already) active. Undo with ``uninstall_global``.
    """
    global _orig_async_init
    if _orig_async_init is not None:
        return True
    orig = httpx.AsyncClient.__init__

    def __init__(self, *args: Any, **kwargs: Any) -> None:  # noqa: N807
        orig(self, *args, **kwargs)
        try:
            if getattr(self, _FLAG, None) is None:
                install(self, infer_source(2))
        except Exception as exc:  # noqa: BLE001
            _log(f"auto-install failed: {exc!r}")

    __init__.__wrapped__ = orig  # type: ignore[attr-defined]
    httpx.AsyncClient.__init__ = __init__  # type: ignore[method-assign]
    _orig_async_init = orig
    return True


def uninstall_global() -> None:
    global _orig_async_init
    if _orig_async_init is not None:
        httpx.AsyncClient.__init__ = _orig_async_init  # type: ignore[method-assign]
        _orig_async_init = None


def global_installed() -> bool:
    return _orig_async_init is not None
