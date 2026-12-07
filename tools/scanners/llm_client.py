#!/usr/bin/env python3
"""Shared optional AI-assist layer for the defensive scanner suite.

Provides a single async entry point, :func:`ask_llm`, that talks to either:

* ``openai`` -- an OpenAI-compatible ``/chat/completions`` HTTP endpoint,
  configured through the ``OPENAI_API_KEY``, ``OPENAI_BASE_URL`` and
  ``OPENAI_MODEL`` environment variables; or
* ``mcp`` -- a Model Context Protocol server launched over stdio from the
  command in ``MCP_SERVER_CMD``, using the MCP JSON-RPC handshake
  (initialize -> tools/list -> tools/call) and a chat/completion tool.

The layer is entirely optional. Callers first :func:`configure_llm`, then call
:func:`ask_llm` (or the sync wrapper :func:`ask_llm_sync`). When the backend is
unavailable (missing key or command), an :class:`LLMUnavailable` exception is
raised so callers can degrade gracefully rather than crash. A dry-run mode
prints the prompts that *would* be sent and returns a placeholder.
"""

from __future__ import annotations

import asyncio
import json
import os
import shlex
import sys
from dataclasses import dataclass

try:
    import httpx
except ImportError:  # pragma: no cover
    httpx = None  # type: ignore[assignment]


class LLMUnavailable(Exception):
    """Raised when the selected LLM backend is not configured/reachable."""


@dataclass
class _Config:
    """Module-level LLM configuration."""

    backend: str = "openai"
    dry_run: bool = False
    timeout: float = 60.0


_CONFIG = _Config()


def configure_llm(
    backend: str = "openai", *, dry_run: bool = False, timeout: float = 60.0
) -> None:
    """Configure the module-level LLM backend and behaviour."""
    _CONFIG.backend = backend
    _CONFIG.dry_run = dry_run
    _CONFIG.timeout = timeout


async def ask_llm(system: str, user: str, *, max_tokens: int = 1024) -> str:
    """Send a system+user prompt to the configured backend and return text.

    In dry-run mode, prints the prompt and returns a placeholder string without
    contacting any backend. Raises :class:`LLMUnavailable` if the backend is not
    configured.
    """
    if _CONFIG.dry_run:
        _print_dry_run(system, user, max_tokens)
        return "[DRY-RUN] (no request sent)"

    if _CONFIG.backend == "openai":
        return await _ask_openai(system, user, max_tokens)
    if _CONFIG.backend == "mcp":
        return await _ask_mcp(system, user, max_tokens)
    raise LLMUnavailable(f"unknown LLM backend: {_CONFIG.backend!r}")


def ask_llm_sync(system: str, user: str, *, max_tokens: int = 1024) -> str:
    """Synchronous wrapper around :func:`ask_llm` for non-async callers."""
    return asyncio.run(ask_llm(system, user, max_tokens=max_tokens))


def _print_dry_run(system: str, user: str, max_tokens: int) -> None:
    """Print the prompt that would be sent to the LLM."""
    print("  --- LLM DRY RUN -------------------------------------------", file=sys.stderr)
    print(f"  backend   : {_CONFIG.backend}", file=sys.stderr)
    print(f"  max_tokens: {max_tokens}", file=sys.stderr)
    print("  [system]", file=sys.stderr)
    for line in system.splitlines() or [""]:
        print(f"    {line}", file=sys.stderr)
    print("  [user]", file=sys.stderr)
    for line in user.splitlines() or [""]:
        print(f"    {line}", file=sys.stderr)
    print("  -----------------------------------------------------------", file=sys.stderr)


async def _ask_openai(system: str, user: str, max_tokens: int) -> str:
    """Call an OpenAI-compatible chat/completions endpoint."""
    if httpx is None:
        raise LLMUnavailable("httpx is not installed")
    api_key = os.environ.get("OPENAI_API_KEY")
    if not api_key:
        raise LLMUnavailable(
            "OPENAI_API_KEY is not set; cannot use the openai backend"
        )
    base_url = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip(
        "/"
    )
    model = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")
    payload = {
        "model": model,
        "max_tokens": max_tokens,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    }
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    try:
        async with httpx.AsyncClient(timeout=_CONFIG.timeout) as client:
            resp = await client.post(
                f"{base_url}/chat/completions", json=payload, headers=headers
            )
            resp.raise_for_status()
            data = resp.json()
    except httpx.HTTPError as exc:
        raise LLMUnavailable(f"OpenAI-compatible request failed: {exc}") from exc
    try:
        return data["choices"][0]["message"]["content"].strip()
    except (KeyError, IndexError, TypeError) as exc:
        raise LLMUnavailable(f"unexpected OpenAI response shape: {exc}") from exc


# --------------------------------------------------------------------------
# Minimal MCP stdio client
# --------------------------------------------------------------------------

_MCP_PROTOCOL_VERSION = "2024-11-05"


async def _ask_mcp(system: str, user: str, max_tokens: int) -> str:
    """Launch an MCP stdio server and call a chat/completion tool once."""
    cmd = os.environ.get("MCP_SERVER_CMD")
    if not cmd:
        raise LLMUnavailable(
            "MCP_SERVER_CMD is not set; cannot use the mcp backend"
        )
    argv = shlex.split(cmd)
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except (OSError, ValueError) as exc:
        raise LLMUnavailable(f"could not launch MCP server {cmd!r}: {exc}") from exc

    try:
        return await asyncio.wait_for(
            _mcp_exchange(proc, system, user, max_tokens), timeout=_CONFIG.timeout
        )
    except asyncio.TimeoutError as exc:
        raise LLMUnavailable("MCP server timed out") from exc
    finally:
        await _mcp_shutdown(proc)


async def _mcp_send(proc: asyncio.subprocess.Process, msg: dict) -> None:
    """Write a single newline-delimited JSON-RPC message to the server."""
    assert proc.stdin is not None
    proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
    await proc.stdin.drain()


async def _mcp_read(proc: asyncio.subprocess.Process) -> dict:
    """Read a single newline-delimited JSON-RPC message from the server."""
    assert proc.stdout is not None
    line = await proc.stdout.readline()
    if not line:
        raise LLMUnavailable("MCP server closed the connection unexpectedly")
    return json.loads(line.decode("utf-8"))


async def _mcp_exchange(
    proc: asyncio.subprocess.Process, system: str, user: str, max_tokens: int
) -> str:
    """Run initialize -> tools/list -> tools/call and extract text output."""
    # 1. initialize
    await _mcp_send(
        proc,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": _MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "scanner-suite", "version": "1.0"},
            },
        },
    )
    await _mcp_read(proc)  # initialize result
    await _mcp_send(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})

    # 2. tools/list
    await _mcp_send(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    listing = await _mcp_read(proc)
    tools = listing.get("result", {}).get("tools", [])
    if not tools:
        raise LLMUnavailable("MCP server advertised no tools")

    names = [t.get("name") for t in tools]
    chosen = None
    for preferred in ("chat", "complete"):
        if preferred in names:
            chosen = preferred
            break
    if chosen is None:
        chosen = names[0]
        print(
            f"  [mcp] no 'chat'/'complete' tool; falling back to '{chosen}'",
            file=sys.stderr,
        )

    # 3. tools/call -- pass a few common argument spellings so simple servers work.
    combined = f"{system}\n\n{user}"
    arguments = {
        "system": system,
        "prompt": combined,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "max_tokens": max_tokens,
    }
    await _mcp_send(
        proc,
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": chosen, "arguments": arguments},
        },
    )
    result = await _mcp_read(proc)
    return _extract_mcp_text(result)


def _extract_mcp_text(result: dict) -> str:
    """Extract text from an MCP tools/call result envelope."""
    if "error" in result:
        raise LLMUnavailable(f"MCP tool error: {result['error']}")
    content = result.get("result", {}).get("content", [])
    parts: list[str] = []
    for item in content:
        if isinstance(item, dict) and item.get("type") == "text":
            parts.append(item.get("text", ""))
    if not parts:
        raise LLMUnavailable("MCP tool returned no text content")
    return "\n".join(parts).strip()


async def _mcp_shutdown(proc: asyncio.subprocess.Process) -> None:
    """Close stdin and terminate the MCP subprocess cleanly."""
    try:
        if proc.stdin is not None and not proc.stdin.is_closing():
            proc.stdin.close()
    except (OSError, RuntimeError):
        pass
    try:
        proc.terminate()
    except ProcessLookupError:
        return
    try:
        await asyncio.wait_for(proc.wait(), timeout=5)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
