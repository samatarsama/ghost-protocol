"""LLM client supporting an OpenAI-compatible HTTP backend and an MCP stdio backend.

Backend selection:
  * LLM_BACKEND env var ("openai" or "mcp") takes precedence.
  * Otherwise defaults to "openai" when OPENAI_API_KEY is set, else "none".

A dry-run mode (LLM_DRY_RUN=1) short-circuits all backends: it logs the prompts
to stderr and returns a fixed placeholder, so the rest of the suite can be
exercised without any model credentials.
"""
from __future__ import annotations

import asyncio
import contextvars
import json
import os
import sys
import time
from typing import AsyncIterator, Optional, Union

import httpx


# --- audit hook (see README_audit.md) ---------------------------------------
# modules.audit assigns a callable here on import. ask_llm() calls it once per
# completion with keyword args: system, user, response, duration_ms, backend,
# model, stream, error, tokens_prompt, tokens_completion, source, caller.
# When it is None (audit module absent) ask_llm behaves exactly as before.
_llm_record_hook = None
# Per-call sink for token usage (a dict set by ask_llm, filled by _openai_complete).
_llm_usage_sink: contextvars.ContextVar = contextvars.ContextVar("llm_usage_sink", default=None)


class LLMUnavailable(Exception):
    """Raised when no usable LLM backend is configured but one is required."""


def _dry_run_enabled() -> bool:
    return os.environ.get("LLM_DRY_RUN", "") not in ("", "0", "false", "False")


def select_backend() -> str:
    """Return the active backend name: 'openai', 'mcp', or 'none'."""
    backend = os.environ.get("LLM_BACKEND", "").strip().lower()
    if backend in ("openai", "mcp", "none"):
        return backend
    if os.environ.get("OPENAI_API_KEY"):
        return "openai"
    return "none"


def backend_label() -> str:
    """Label for the health endpoint: 'openai' | 'mcp' | 'none'."""
    return select_backend()


# ---------------------------------------------------------------------------
# OpenAI-compatible backend
# ---------------------------------------------------------------------------
def _openai_config() -> dict:
    base = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    return {
        "url": f"{base}/chat/completions",
        "api_key": os.environ.get("OPENAI_API_KEY", ""),
        "model": os.environ.get("OPENAI_MODEL", "gpt-4o-mini"),
    }


async def _openai_complete(system: str, user: str, max_tokens: int) -> str:
    cfg = _openai_config()
    payload = {
        "model": cfg["model"],
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "max_tokens": max_tokens,
        "stream": False,
    }
    headers = {"Authorization": f"Bearer {cfg['api_key']}", "Content-Type": "application/json"}
    async with httpx.AsyncClient(timeout=120.0) as client:
        resp = await client.post(cfg["url"], json=payload, headers=headers)
        resp.raise_for_status()
        data = resp.json()
    sink = _llm_usage_sink.get()
    if sink is not None:  # only set while the audit hook is installed
        sink.update(data.get("usage") or {})
    return data["choices"][0]["message"]["content"]


async def _openai_stream(system: str, user: str, max_tokens: int) -> AsyncIterator[str]:
    cfg = _openai_config()
    payload = {
        "model": cfg["model"],
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "max_tokens": max_tokens,
        "stream": True,
    }
    headers = {"Authorization": f"Bearer {cfg['api_key']}", "Content-Type": "application/json"}
    async with httpx.AsyncClient(timeout=120.0) as client:
        async with client.stream("POST", cfg["url"], json=payload, headers=headers) as resp:
            resp.raise_for_status()
            async for line in resp.aiter_lines():
                if not line or not line.startswith("data:"):
                    continue
                data = line[len("data:"):].strip()
                if data == "[DONE]":
                    break
                try:
                    chunk = json.loads(data)
                except json.JSONDecodeError:
                    continue
                choices = chunk.get("choices") or []
                if not choices:
                    continue
                delta = choices[0].get("delta") or {}
                piece = delta.get("content")
                if piece:
                    yield piece


# ---------------------------------------------------------------------------
# MCP stdio backend (minimal JSON-RPC client)
# ---------------------------------------------------------------------------
class _MCPStdioClient:
    def __init__(self, cmd: str):
        self._cmd = cmd
        self._proc: Optional[asyncio.subprocess.Process] = None
        self._id = 0

    async def __aenter__(self) -> "_MCPStdioClient":
        self._proc = await asyncio.create_subprocess_shell(
            self._cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        return self

    async def __aexit__(self, *exc) -> None:
        if self._proc and self._proc.returncode is None:
            try:
                self._proc.terminate()
                await asyncio.wait_for(self._proc.wait(), timeout=5.0)
            except (ProcessLookupError, asyncio.TimeoutError):
                try:
                    self._proc.kill()
                except ProcessLookupError:
                    pass

    def _next_id(self) -> int:
        self._id += 1
        return self._id

    async def _send(self, method: str, params: Optional[dict] = None, *, notify: bool = False):
        assert self._proc and self._proc.stdin
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        if not notify:
            msg["id"] = self._next_id()
        line = json.dumps(msg) + "\n"
        self._proc.stdin.write(line.encode("utf-8"))
        await self._proc.stdin.drain()
        if notify:
            return None
        return await self._read_response(msg["id"])

    async def _read_response(self, expect_id: int) -> dict:
        assert self._proc and self._proc.stdout
        while True:
            raw = await asyncio.wait_for(self._proc.stdout.readline(), timeout=120.0)
            if not raw:
                raise LLMUnavailable("MCP server closed the connection unexpectedly.")
            try:
                msg = json.loads(raw.decode("utf-8").strip())
            except json.JSONDecodeError:
                continue
            if msg.get("id") == expect_id:
                if "error" in msg:
                    raise LLMUnavailable(f"MCP server error: {msg['error']}")
                return msg.get("result", {})

    async def initialize(self) -> None:
        await self._send(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "recon-suite", "version": "0.1"},
            },
        )
        await self._send("notifications/initialized", {}, notify=True)

    async def list_tools(self) -> list:
        result = await self._send("tools/list", {})
        return result.get("tools", []) or []

    async def call_tool(self, name: str, arguments: dict) -> str:
        result = await self._send("tools/call", {"name": name, "arguments": arguments})
        # content is a list of {type, text}
        parts = result.get("content", []) or []
        texts = [p.get("text", "") for p in parts if isinstance(p, dict) and p.get("type") == "text"]
        return "\n".join(t for t in texts if t) or json.dumps(result)


async def _mcp_complete(system: str, user: str) -> str:
    cmd = os.environ.get("MCP_SERVER_CMD", "").strip()
    if not cmd:
        raise LLMUnavailable("LLM_BACKEND=mcp but MCP_SERVER_CMD is not set.")
    async with _MCPStdioClient(cmd) as client:
        await client.initialize()
        tools = await client.list_tools()
        chat_tool = None
        for tool in tools:
            name = (tool.get("name") or "").lower()
            if "chat" in name or "complet" in name:
                chat_tool = tool
                break
        if chat_tool is None and tools:
            chat_tool = tools[0]
        if chat_tool is None:
            raise LLMUnavailable("MCP server exposed no tools to call.")
        prompt = f"{system}\n\n{user}" if system else user
        return await client.call_tool(chat_tool["name"], {"prompt": prompt, "text": prompt})


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------
async def _ask_llm_impl(
    system: str,
    user: str,
    *,
    max_tokens: int = 1024,
    stream: bool = False,
) -> Union[str, AsyncIterator[str]]:
    """Ask the configured LLM backend. Returns a string, or an async iterator of
    string chunks when stream=True."""
    if _dry_run_enabled():
        print(f"[llm dry-run] SYSTEM: {system}", file=sys.stderr)
        print(f"[llm dry-run] USER: {user}", file=sys.stderr)
        if stream:
            async def _one() -> AsyncIterator[str]:
                yield "[dry-run response]"
            return _one()
        return "[dry-run response]"

    backend = select_backend()
    if backend == "none":
        raise LLMUnavailable(
            "No LLM backend configured. Set OPENAI_API_KEY (openai) or "
            "LLM_BACKEND=mcp with MCP_SERVER_CMD, or LLM_DRY_RUN=1 for testing."
        )

    if backend == "openai":
        if stream:
            return _openai_stream(system, user, max_tokens)
        return await _openai_complete(system, user, max_tokens)

    if backend == "mcp":
        text = await _mcp_complete(system, user)
        if stream:
            async def _one() -> AsyncIterator[str]:
                yield text
            return _one()
        return text

    raise LLMUnavailable(f"Unknown LLM backend: {backend!r}")


async def ask_llm(
    system: str,
    user: str,
    *,
    max_tokens: int = 1024,
    stream: bool = False,
    source: Optional[str] = None,
) -> Union[str, AsyncIterator[str]]:
    """Ask the configured LLM backend. Returns a string, or an async iterator of
    string chunks when stream=True.

    Thin wrapper around ``_ask_llm_impl`` that reports each completion (or
    failure) to ``_llm_record_hook`` when the audit module has installed one.
    ``source`` labels the call in the LLM Records log (e.g. "ai_triage_sqli");
    it has no effect on the completion itself.
    """
    hook = _llm_record_hook
    if hook is None:
        return await _ask_llm_impl(system, user, max_tokens=max_tokens, stream=stream)

    caller = sys._getframe(1).f_globals.get("__name__", "")
    started = time.monotonic()
    dry = _dry_run_enabled()
    backend = "dry_run" if dry else select_backend()
    model = "dry-run" if dry else (_openai_config()["model"] if backend == "openai" else backend)
    usage: dict = {}
    _llm_usage_sink.set(usage)

    def _emit(response: str, error: Optional[str] = None) -> None:
        try:  # auditing must never break the completion
            hook(
                system=system, user=user, response=response, error=error,
                duration_ms=int((time.monotonic() - started) * 1000),
                backend=backend, model=model, stream=stream, source=source, caller=caller,
                tokens_prompt=usage.get("prompt_tokens"),
                tokens_completion=usage.get("completion_tokens"),
            )
        except Exception as exc:  # noqa: BLE001
            print(f"[llm] record hook failed: {exc!r}", file=sys.stderr)

    try:
        result = await _ask_llm_impl(system, user, max_tokens=max_tokens, stream=stream)
    except Exception as exc:
        _emit("", f"{type(exc).__name__}: {exc}")
        raise
    if not stream:
        _emit(result)  # type: ignore[arg-type]
        return result

    async def _tee() -> AsyncIterator[str]:
        parts: list = []
        error: Optional[str] = None
        try:
            async for chunk in result:  # type: ignore[union-attr]
                parts.append(chunk)
                yield chunk
        except GeneratorExit:
            error = "stream closed before completion"
            raise
        except BaseException as exc:
            error = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            _emit("".join(parts), error)

    return _tee()
