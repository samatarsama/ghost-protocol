#!/usr/bin/env python3
"""Standalone MCP (Model Context Protocol) server for the recon suite.

Speaks JSON-RPC 2.0 (MCP spec 2024-11-05) over stdio by default, wrapping the
recon-suite FastAPI backend so any MCP client (Codex, Claude Desktop, ...) can
drive the whole suite. The backend's scope enforcement still gates everything.

Methods: initialize, notifications/initialized, tools/list, tools/call,
resources/list, resources/read, prompts/list, prompts/get, ping.

Transports:
  --transport stdio   (default) line-delimited JSON-RPC on stdin/stdout
  --transport http    optional SSE/HTTP (best effort; stdio is the priority)

Backend access:
  --backend-mode http    (default) httpx calls to RECON_SUITE_URL / PORT
  --backend-mode inproc  (future work) not implemented; falls back to http

Logs go to stderr only, so stdout stays a clean JSON-RPC channel.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from typing import Any, Dict, Optional

# Allow running both as `python3 backend/mcp_server.py` and with backend/ on
# the path (PYTHONPATH set by the launcher).
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import mcp_prompts  # noqa: E402
import mcp_resources  # noqa: E402
import mcp_tools  # noqa: E402
from mcp_tools import Backend, MCPError  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "recon-suite", "version": "1.0.0"}
CAPABILITIES = {
    "tools": {"listChanged": False},
    "resources": {"subscribe": False, "listChanged": False},
    "prompts": {"listChanged": False},
}


def log(*args: Any) -> None:
    print("[mcp-server]", *args, file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# JSON-RPC server core (transport-agnostic)
# ---------------------------------------------------------------------------
class ReconMCPServer:
    """Dispatches JSON-RPC messages to MCP method handlers.

    Construct with a :class:`Backend`. ``available_routes`` is discovered at
    startup (:meth:`probe`) and used to hide optional tools whose route the
    live backend doesn't expose.
    """

    def __init__(self, backend: Backend, *, available_routes: Optional[set] = None):
        self.backend = backend
        self.available_routes = available_routes  # None => expose all tools
        self.initialized = False

    async def probe(self) -> None:
        """Verify the backend is reachable and learn which routes exist."""
        try:
            health = await self.backend.get("/api/health")
        except MCPError as exc:
            raise SystemExit(
                f"[mcp-server] FATAL: backend not reachable at "
                f"{self.backend.base_url}/api/health ({exc.message}). "
                f"Start the FastAPI server first (scripts/start.sh)."
            )
        log(f"backend healthy at {self.backend.base_url}: "
            f"scope_loaded={health.get('scope_loaded')} "
            f"llm={(health.get('llm') or {}).get('backend')}")
        self.available_routes = await self.backend.available_routes()
        optional = [t["name"] for t in mcp_tools.TOOLS
                    if t.get("requires_route")
                    and t["requires_route"] in (self.available_routes or set())]
        if optional:
            log(f"optional tools available: {', '.join(optional)}")

    # -- method dispatch ----------------------------------------------------
    async def handle(self, message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Handle one parsed JSON-RPC message. Returns a response dict, or
        None for notifications (no id)."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return self._error(message.get("id") if isinstance(message, dict) else None,
                               -32600, "Invalid Request")
        method = message.get("method")
        msg_id = message.get("id")
        params = message.get("params") or {}
        is_notification = "id" not in message

        try:
            result = await self._dispatch(method, params)
        except MCPError as exc:
            if is_notification:
                log(f"error in notification {method}: {exc.message}")
                return None
            return {"jsonrpc": "2.0", "id": msg_id, "error": exc.to_dict()}
        except Exception as exc:  # noqa: BLE001
            if is_notification:
                log(f"unhandled error in notification {method}: {exc}")
                return None
            return self._error(msg_id, -32603, f"Internal error: {exc}")

        if is_notification:
            return None  # notifications never get a response
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    async def _dispatch(self, method: Optional[str], params: Dict[str, Any]) -> Any:
        if method == "initialize":
            self.initialized = True
            return {
                "protocolVersion": PROTOCOL_VERSION,
                "serverInfo": SERVER_INFO,
                "capabilities": CAPABILITIES,
            }
        if method in ("notifications/initialized", "initialized"):
            return None  # notification; handle() drops the response
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": mcp_tools.list_tools(self.available_routes)}
        if method == "tools/call":
            name = params.get("name")
            if not name:
                raise MCPError("tools/call requires 'name'", code=-32602)
            return await mcp_tools.call_tool(
                self.backend, name, params.get("arguments") or {})
        if method == "resources/list":
            return {"resources": mcp_resources.list_resources()}
        if method == "resources/read":
            uri = params.get("uri")
            if not uri:
                raise MCPError("resources/read requires 'uri'", code=-32602)
            contents = await mcp_resources.read_resource(self.backend, uri)
            return {"contents": contents}
        if method == "prompts/list":
            return {"prompts": mcp_prompts.list_prompts()}
        if method == "prompts/get":
            name = params.get("name")
            if not name:
                raise MCPError("prompts/get requires 'name'", code=-32602)
            return mcp_prompts.get_prompt(name, params.get("arguments") or {})
        raise MCPError(f"method not found: {method!r}", code=-32601)

    @staticmethod
    def _error(msg_id: Any, code: int, message: str) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


# ---------------------------------------------------------------------------
# stdio transport
# ---------------------------------------------------------------------------
async def run_stdio(server: ReconMCPServer) -> None:
    loop = asyncio.get_event_loop()
    reader = asyncio.StreamReader()
    protocol = asyncio.StreamReaderProtocol(reader)
    await loop.connect_read_pipe(lambda: protocol, sys.stdin)
    log("stdio transport ready; waiting for messages")

    while True:
        raw = await reader.readline()
        if not raw:  # EOF, client closed stdin
            log("stdin closed; shutting down")
            break
        line = raw.decode("utf-8", "replace").strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            _write_stdout(server._error(None, -32700, f"Parse error: {exc}"))
            continue
        response = await server.handle(message)
        if response is not None:
            _write_stdout(response)


def _write_stdout(obj: Dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


# ---------------------------------------------------------------------------
# HTTP/SSE transport (best effort; optional)
# ---------------------------------------------------------------------------
async def run_http(server: ReconMCPServer, host: str, port: int) -> None:
    try:
        import uvicorn
        from starlette.applications import Starlette
        from starlette.requests import Request
        from starlette.responses import JSONResponse
        from starlette.routing import Route
    except ImportError as exc:  # pragma: no cover
        raise SystemExit(f"[mcp-server] HTTP transport needs starlette/uvicorn: {exc}")

    async def rpc(request: "Request"):
        try:
            message = await request.json()
        except Exception:  # noqa: BLE001
            return JSONResponse(server._error(None, -32700, "Parse error"))
        response = await server.handle(message)
        return JSONResponse(response if response is not None else {"ok": True})

    app = Starlette(routes=[Route("/rpc", rpc, methods=["POST"])])
    log(f"http transport on http://{host}:{port}/rpc (POST JSON-RPC)")
    config = uvicorn.Config(app, host=host, port=port, log_level="warning")
    await uvicorn.Server(config).serve()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="recon-suite MCP server")
    p.add_argument("--transport", choices=["stdio", "http"],
                   default=os.environ.get("MCP_TRANSPORT", "stdio"))
    p.add_argument("--backend-mode", choices=["http", "inproc"],
                   default=os.environ.get("MCP_BACKEND_MODE", "http"))
    p.add_argument("--backend-url", default=None,
                   help="Backend base URL (default: RECON_SUITE_URL or http://127.0.0.1:PORT)")
    p.add_argument("--host", default=os.environ.get("MCP_HTTP_HOST", "127.0.0.1"))
    p.add_argument("--port", type=int, default=int(os.environ.get("MCP_HTTP_PORT", "8910")))
    return p


async def _amain(args: argparse.Namespace) -> None:
    if args.backend_mode == "inproc":
        log("WARNING: --backend-mode inproc is not implemented yet; using http.")
    backend = Backend(args.backend_url)
    server = ReconMCPServer(backend)
    try:
        await server.probe()
        if args.transport == "http":
            await run_http(server, args.host, args.port)
        else:
            await run_stdio(server)
    finally:
        await backend.aclose()


def main() -> None:
    args = build_arg_parser().parse_args()
    try:
        asyncio.run(_amain(args))
    except KeyboardInterrupt:
        log("interrupted")


if __name__ == "__main__":
    main()
