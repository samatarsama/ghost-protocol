# Recon Suite, Backend Core

FastAPI backend for an authorized security-reconnaissance suite. This document
covers the **backend core**: app skeleton, scope enforcement, LLM client, chat,
jobs, and the scope API. Recon modules and report modules are owned by other
components and mount into the same app.

## Layout

```
backend/
  app.py              FastAPI entry; CORS, static mount, routers, /api/health
  scope.py            Scope dataclass + load/save + matching + current-scope state
  llm.py              OpenAI-compatible + MCP stdio client; ask_llm()
  jobs.py             In-memory asyncio job registry
  routes/
    chat.py           POST /api/chat, GET /api/chat/history
    jobs.py           GET /api/jobs, GET /api/jobs/{id}, POST /api/jobs/{id}/cancel
    scope.py          POST/GET /api/scope, POST /api/scope/check
  requirements.txt
scope/
  example.json        Safe loopback-only example scope
  current.json        Active scope (created when you POST a scope)
reports/
  chat_history.json   Last chat turns
  jobs.jsonl          One line per finished job
```

## Install & run

```bash
pip install --break-system-packages -r backend/requirements.txt
cd backend
uvicorn app:app --host 127.0.0.1 --port 8900
```

On startup the app loads `scope/current.json` if present, else logs `no scope loaded`.

## Endpoints

- `GET  /api/health` → `{"status":"ok","scope_loaded":bool,"llm_backend":"openai|mcp|none"}`
- `GET  /api/scope` → current scope or `{"loaded": false}`
- `POST /api/scope` → validate + set + save a scope JSON to `scope/current.json`
- `POST /api/scope/check` → body `{host?,port?,url?}` → per-field `{ok,reason}`
- `POST /api/chat` → body `{messages:[{role,content}], stream?}`; SSE when `stream=true`
- `GET  /api/chat/history` → last 50 stored turns
- `GET  /api/jobs`, `GET /api/jobs/{id}`, `POST /api/jobs/{id}/cancel`

## LLM configuration

Backend chosen by `LLM_BACKEND` (`openai`|`mcp`), else `openai` if `OPENAI_API_KEY`
is set, else `none` (calling `ask_llm` then raises `LLMUnavailable`).

| Env var | Purpose | Default |
|---|---|---|
| `LLM_BACKEND` | force backend | auto |
| `OPENAI_API_KEY` | bearer token (openai) |, |
| `OPENAI_BASE_URL` | API base | `https://api.openai.com/v1` |
| `OPENAI_MODEL` | model name | `gpt-4o-mini` |
| `MCP_SERVER_CMD` | shell cmd to spawn MCP stdio server |, |
| `LLM_DRY_RUN` | `1` → log prompts, return `[dry-run response]` | off |

## Scope model

`Scope(owner, authorized_at, hosts[], ports[], url_prefixes[], notes)`.
Hosts match exactly or by CIDR (`ipaddress`). Ports match exact or range string
`"8000-9000"`. URLs match by prefix. `require_in_scope(scope, host=, port=, url=)`
raises `ScopeViolation` with a clear message, use it as a guard in recon modules.
The current scope is held in thread-safe module state (`set_current_scope` /
`get_current_scope`).

## For other agents

Add `routes/recon.py` / `routes/reports.py` exposing a FastAPI `router`; `app.py`
imports them defensively, so startup works before they exist. Guard every outbound
action with `scope.require_in_scope(...)`. Run long work through
`jobs.submit_job(coro, name=..., kind=...)`.
