#!/usr/bin/env bash
# One-shot starter for the Recon Suite backend (serves the SPA at /).
#
# Usage:  scripts/start.sh            # listens on 127.0.0.1:8900
#         PORT=9001 scripts/start.sh  # override the port
#
# Keep NO_PROXY set so loopback traffic (the reports push, local scans) never
# goes through an outbound proxy.
set -euo pipefail

export NO_PROXY="127.0.0.1,localhost"
export no_proxy="127.0.0.1,localhost"

PORT="${PORT:-8900}"
# The recon orchestrator and the scanner routes push findings to this port.
export PORT

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE/../backend"
exec uvicorn app:app --host 127.0.0.1 --port "${PORT}"
