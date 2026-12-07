# Recon Suite, MCP Server

The **Model Context Protocol (MCP)** is an open JSON-RPC protocol that lets AI
agents call external tools, read resources, and use prompt templates. This MCP
server exposes the entire recon suite, scope, recon, scanners, jobs, reports,
and the LLM chat assistant, to any MCP client (OpenAI's **Codex**, **Claude
Desktop**, or anything that speaks MCP).

The server is a **thin stdio wrapper over the suite's FastAPI backend**. Every
action goes through the same `/api/*` routes the web UI uses, so **scope
enforcement still gates everything**, an MCP client cannot run anything out of
scope because the underlying API refuses it.

---

## Quick start

You need two processes: the FastAPI backend, and the MCP server that wraps it.

```bash
# 1. Start the backend (listens on 127.0.0.1:8900).
#    Use LLM_DRY_RUN=1 if you have no model credentials and just want to test.
LLM_DRY_RUN=1 scripts/start.sh

# 2. The MCP client spawns the MCP server itself over stdio. To test it by hand:
RECON_SUITE_URL=http://127.0.0.1:8900 scripts/mcp_stdio.sh
# then type JSON-RPC lines on stdin, e.g.:
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"cli","version":"1"}}}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
```

The MCP server checks `GET /api/health` at startup and **exits with a clear
error if the backend isn't reachable**. It also probes `/openapi.json` to learn
which optional routes exist (OWASP / version scanning) and only advertises
those tools when their routes are mounted.

---

## Point Codex at it

Codex reads MCP servers from its config (e.g. `~/.codex/config.json`). Copy the
block from `scripts/codex_mcp_config.example.json` and set the absolute path:

```json
{
  "mcpServers": {
    "recon-suite": {
      "command": "/absolute/path/to/recon_suite/scripts/mcp_stdio.sh",
      "args": [],
      "env": { "RECON_SUITE_URL": "http://127.0.0.1:8900" }
    }
  }
}
```

Start the backend first, then start Codex; `recon-suite` and all its tools
appear automatically.

## Point Claude Desktop at it

Same shape, in `claude_desktop_config.json` (macOS:
`~/Library/Application Support/Claude/claude_desktop_config.json`). Copy
`scripts/claude_desktop_mcp_config.example.json`, fix the path, and restart
Claude Desktop. The suite's tools show up under the plug icon.

---

## Tools

| Tool | Purpose |
|------|---------|
| `scope_load` | Load/replace the authorization scope (the gate for everything). |
| `scope_get` | Return the currently loaded scope. |
| `scope_check` | Check whether a host/port/url is in scope. |
| `scope_example` | Return a safe loopback-only example scope. |
| `recon_subdomains` | Enumerate subdomains (passive + optional brute/resolve). Returns a `job_id`. |
| `recon_shodan` | Shodan lookup for an IP, hostname, or query. |
| `recon_dorks` | Build Google/Bing dork URLs (URLs only; nothing fetched). |
| `scanner_portscan` | TCP connect port scan of an in-scope host. Returns a `job_id`. |
| `scanner_sqli` | SQL-injection probe on an in-scope URL param. Returns a `job_id`. |
| `scanner_xss` | Reflected-XSS probe on an in-scope URL param. Returns a `job_id`. |
| `scanner_promptinject` | Prompt-injection probe on an in-scope LLM endpoint. Returns a `job_id`. |
| `scanner_fuzzer` | HTTP parameter/endpoint fuzzer. Returns a `job_id`. |
| `owasp_scan` | OWASP-category checks (only if `/api/owasp/scan` is mounted). |
| `version_scan` | Software version fingerprinting (only if `/api/versions/scan` is mounted). |
| `cve_lookup` | CVE lookup by product/vendor/version (only if `/api/versions/lookup` is mounted). |
| `job_list` | List all background jobs. |
| `job_get` | Full detail (incl. result) for one job. |
| `job_wait` | Block until a job completes/fails or times out. |
| `job_cancel` | Request cancellation of an in-flight job. |
| `reports_list` | List findings, filtered by target/source/severity/marked. |
| `reports_get` | A single finding (with its marks). |
| `reports_stats` | Summary counts across findings and marks. |
| `reports_mark` | Mark a finding for deeper testing (by id, or create-and-mark). |
| `reports_update_mark` | Update a mark's note/status/plan. |
| `reports_export` | Export the report as html/json/markdown (returns the text). |
| `chat_send` | Ask the suite's security-recon LLM assistant (non-streaming). |
| `recon_full_workflow` | Composite: scope-check → subdomains → wait → Shodan per in-scope IP. |
| `triage_findings` | List unmarked high/critical findings with a suggested priority (does **not** auto-mark). |

Typical async flow: a scanner/recon tool returns `{"job_id": ...}`; call
`job_wait` (or poll `job_get`) to block on it; then read results with
`reports_list` / `reports_stats`.

## Resources (read-only)

| URI | Contents |
|-----|----------|
| `recon-suite://scope/current` | Current scope JSON. |
| `recon-suite://reports/findings` | Full findings list (JSON, capped at 500). |
| `recon-suite://reports/marks` | Marks list. |
| `recon-suite://reports/stats` | Stats JSON. |
| `recon-suite://reports/export/html` | The HTML report export. |
| `recon-suite://jobs/history` | Tail of `reports/jobs.jsonl` (last 100). |
| `recon-suite://docs/readme` | The suite's `README.md`. |

## Prompts (slash-command templates)

| Prompt | Args | Purpose |
|--------|------|---------|
| `authorize-engagement` | `scope_description`, `owner`, `authorization_date` | Walk through building a scope file safely before testing. |
| `triage-findings` |, | Review findings and recommend which to mark. |
| `write-vdp-report` | `finding_ids` | Draft a responsible-disclosure report from marked findings. |
| `plan-retest` | `mark_id` | Draft a step-by-step retest plan and save it to the mark. |

---

## Configuration

| Env var | Default | Meaning |
|---------|---------|---------|
| `RECON_SUITE_URL` | `http://127.0.0.1:$PORT` (or `:8900`) | Backend base URL. |
| `MCP_TRANSPORT` | `stdio` | `stdio` or `http` (overridden by `--transport`). |
| `MCP_BACKEND_MODE` | `http` | `http` or `inproc` (overridden by `--backend-mode`). |
| `MCP_HTTP_HOST` / `MCP_HTTP_PORT` | `127.0.0.1` / `8910` | Bind for the optional HTTP transport. |
| `NO_PROXY` | `127.0.0.1,localhost` | Keeps loopback traffic off any proxy. |

CLI flags: `--transport {stdio,http}`, `--backend-mode {http,inproc}`,
`--backend-url URL`, `--host`, `--port`.

---

## Security note

MCP gives programmatic access to **every scanner in the suite**. Scope is still
the gate: the MCP server is a thin wrapper and cannot run anything out of scope,
because the underlying FastAPI API enforces scope on every call. Still:

- Prefer **stdio transport** on multi-user machines, it's only reachable by the
  process that spawned it (the MCP client), not over the network.
- The optional `--transport http` mode binds a local port with **no auth**; only
  use it on a trusted single-user host, bound to loopback.
- Keep your scope file tight and authorized in writing before loading it.

---

## Running the tests

```bash
python3 backend/tests_mcp.py            # self-contained runner (no pytest)
python3 -m pytest backend/tests_mcp.py  # or via pytest
```

The tests mock the backend with `httpx.MockTransport`, so no live server is
needed; they cover `initialize`, `tools/list`, `tools/call`, `resources/read`,
`prompts/get`, validation, error codes, and a full stdin→stdout round trip.

## Caveats / future work

- **The backend must be running.** The MCP server is a thin wrapper; it makes
  HTTP calls to the FastAPI backend and exits at startup if it can't reach
  `/api/health`.
- **`--backend-mode inproc`** (importing the backend modules directly to skip
  the HTTP hop) is noted as future work; it currently logs a warning and falls
  back to `http`.
- **`--transport http`** is best-effort (a single `POST /rpc` endpoint). The
  priority transport is stdio, which is what Codex and Claude Desktop use.
