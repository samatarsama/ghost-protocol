#!/usr/bin/env bash
# Launches the recon-suite MCP server over stdio.
# The MCP client (Codex, Claude Desktop, etc.) spawns this and speaks JSON-RPC
# over stdin/stdout. The FastAPI backend must already be running (scripts/start.sh).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Keep loopback traffic off any outbound proxy.
export NO_PROXY="${NO_PROXY:-127.0.0.1,localhost}"
export no_proxy="${no_proxy:-127.0.0.1,localhost}"
export PYTHONPATH="$HERE/../backend${PYTHONPATH:+:$PYTHONPATH}"

exec python3 "$HERE/../backend/mcp_server.py" --transport stdio --backend-mode http "$@"
