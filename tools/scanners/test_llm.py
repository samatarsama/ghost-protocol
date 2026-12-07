#!/usr/bin/env python3
"""Unit tests for the optional LLM-assist layer.

Covers dry-run behaviour, the "backend not configured" error path, and a real
stdio round-trip against :mod:`mock_mcp_server` (a mock subprocess).

Run with::

    python3 -m unittest test_llm
"""

from __future__ import annotations

import asyncio
import os
import sys
import unittest

import llm_client


class DryRunTests(unittest.TestCase):
    """Dry-run must never contact a backend."""

    def tearDown(self) -> None:
        llm_client.configure_llm("openai", dry_run=False)

    def test_dry_run_returns_placeholder(self) -> None:
        llm_client.configure_llm("openai", dry_run=True)
        out = asyncio.run(llm_client.ask_llm("sys", "user"))
        self.assertIn("DRY-RUN", out)


class UnavailableTests(unittest.TestCase):
    """Missing configuration must raise LLMUnavailable, not crash."""

    def tearDown(self) -> None:
        llm_client.configure_llm("openai", dry_run=False)
        os.environ.pop("OPENAI_API_KEY", None)
        os.environ.pop("MCP_SERVER_CMD", None)

    def test_openai_without_key(self) -> None:
        os.environ.pop("OPENAI_API_KEY", None)
        llm_client.configure_llm("openai", dry_run=False)
        with self.assertRaises(llm_client.LLMUnavailable):
            asyncio.run(llm_client.ask_llm("s", "u"))

    def test_mcp_without_cmd(self) -> None:
        os.environ.pop("MCP_SERVER_CMD", None)
        llm_client.configure_llm("mcp", dry_run=False)
        with self.assertRaises(llm_client.LLMUnavailable):
            asyncio.run(llm_client.ask_llm("s", "u"))


class McpRoundTripTests(unittest.TestCase):
    """End-to-end stdio exchange with the mock MCP server subprocess."""

    def tearDown(self) -> None:
        llm_client.configure_llm("openai", dry_run=False)
        os.environ.pop("MCP_SERVER_CMD", None)

    def test_mcp_chat_tool(self) -> None:
        here = os.path.dirname(os.path.abspath(__file__))
        server = os.path.join(here, "mock_mcp_server.py")
        os.environ["MCP_SERVER_CMD"] = f"{sys.executable} {server}"
        llm_client.configure_llm("mcp", dry_run=False, timeout=15)
        out = asyncio.run(llm_client.ask_llm("system prompt", "user prompt"))
        self.assertIn("mock mcp response", out)


if __name__ == "__main__":
    unittest.main()
