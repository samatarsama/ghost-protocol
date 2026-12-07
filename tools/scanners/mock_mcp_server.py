#!/usr/bin/env python3
"""Minimal mock MCP stdio server used only by the test-suite.

Speaks just enough of the MCP JSON-RPC protocol (newline-delimited over stdio)
to exercise :mod:`llm_client`'s stdio client: it answers ``initialize``,
advertises a single ``chat`` tool on ``tools/list``, and echoes a canned
response on ``tools/call``.
"""

from __future__ import annotations

import json
import sys


def main() -> int:
    """Read JSON-RPC lines from stdin and respond on stdout."""
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        msg = json.loads(raw)
        method = msg.get("method")
        msg_id = msg.get("id")

        if method == "initialize":
            _respond(msg_id, {"protocolVersion": "2024-11-05", "capabilities": {}})
        elif method == "notifications/initialized":
            continue  # notification, no response
        elif method == "tools/list":
            _respond(
                msg_id,
                {
                    "tools": [
                        {
                            "name": "chat",
                            "description": "Chat completion",
                            "inputSchema": {"type": "object"},
                        }
                    ]
                },
            )
        elif method == "tools/call":
            _respond(
                msg_id,
                {"content": [{"type": "text", "text": "REVIEW - mock mcp response"}]},
            )
        elif msg_id is not None:
            _respond(msg_id, {}, error={"code": -32601, "message": "method not found"})
    return 0


def _respond(msg_id, result, error=None) -> None:
    """Emit a single JSON-RPC response line."""
    out = {"jsonrpc": "2.0", "id": msg_id}
    if error is not None:
        out["error"] = error
    else:
        out["result"] = result
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    sys.exit(main())
