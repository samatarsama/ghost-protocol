# Recon Suite, Audit / Records

Three append-only logs that make what the suite does reviewable after the fact.

| Stream | What it records | File | Rotates at |
|---|---|---|---|
| **Traffic** | every HTTP request sent through an instrumented httpx client | `reports/audit/traffic.jsonl` | 50 MB |
| **Commands** | every audited tool invocation (the app's "shell history") | `reports/audit/commands.jsonl` | 20 MB |
| **LLM Records** | every call to `llm.ask_llm` | `reports/audit/llm_records.jsonl` | 20 MB |

```
backend/modules/audit/__init__.py    audit_command, log_command, audit_context, record_llm (+ installs the LLM hook)
backend/modules/audit/stores.py      TrafficStore / CommandStore / LLMRecordStore, redaction, export
backend/modules/audit/http_hook.py   install(), instrumented_client(), install_global()
backend/modules/audit/models.py      TrafficRecord, CommandRecord, LLMRecord
backend/modules/audit/tests.py       python3 -m unittest modules.audit.tests -v   (run from backend/)
backend/routes/audit.py              /api/audit/*
frontend/tabs/traffic.js             Traffic tab + the log viewer shared by the other two
frontend/tabs/commands.js            Commands tab
frontend/tabs/llm_records.js         LLM Records tab
```

Edits to shared files: `backend/llm.py` (record hook, see below), `backend/app.py` (router
mount block), `frontend/app.js` + `frontend/index.html` (three imports, three routes, three nav links).

Auditing is **fail-safe everywhere**: a failing hook or store write prints one line to stderr
(`[audit] …`) and the audited operation carries on unchanged.

---

## Stores (`stores.py`)

```python
from modules.audit import traffic_store, command_store, llm_store

st = traffic_store()
st.write(record)                      # dict or pydantic model; redacts, locks, rotates
st.tail(100)                          # last N, chronological
st.search({"source": "crawler", "status": "4xx,5xx", "since": "1h", "q": "/login"}, limit=50)
st.count()                            # live file + all rotations
st.stats(); st.purge(older_than_days=30); st.rotate()
```

* **Locking**, `fcntl.flock` on a sidecar `.<name>.lock` plus an in-process lock; each
  record is one `O_APPEND` write. Files are created `0600`.
* **Rotation**, before an append that would push the live file past its cap, the file is
  renamed to `<name>-YYYYMMDD-HHMMSS.jsonl` (UTC; `-N` suffix on a same-second collision)
  and a fresh file is started. Reads span the live file and every rotation.
  Rotated files are never deleted automatically, use the purge endpoint.
* **Search filters**, `since` / `until` (ISO-8601, epoch seconds, or relative `15m` `1h`
  `24h` `7d`), `q` (case-insensitive substring), plus per stream:
  * traffic: `source`, `method`, `scope_verdict`, `status` (`2xx`, `404`, `200-299`,
    `error` = no response; comma list) or `status_min` / `status_max`; `q` matches url, request body, error
  * commands: `action` (prefix; `scanners.*` and `scanners.` both work), `actor`, `source`,
    `status`, `workspace_id`; `q` matches action, target, result, params
  * llm: `source`, `backend`, `model`; `q` matches system, user, response, error

  Equality filters take comma lists (`source=crawler,owasp`). Results are newest first.
  Search is a linear scan, fine at these caps, not an index.

### Redaction (applied inside `write`, so nothing sensitive reaches disk)

| Pattern | Stored as |
|---|---|
| dict keys `authorization`, `proxy-authorization`, `cookie`, `set-cookie`, `x-api-key`, `x-auth-token`, `x-csrf-token` | `<redacted:N bytes>` |
| dict keys `key`, `api_key`, `apikey`, `api-key`, `token`, `access_token`, `refresh_token`, `id_token`, `auth_token`, `secret`, `client_secret`, `password`, `passwd`, `pwd` | `<redacted>` |
| those same names as `name=value` inside any string (URLs, form bodies, error text) | `key=<redacted>` |
| those same names as `"name": "value"` inside JSON text | `"name":"<redacted>"` |
| `Bearer <credential>` / `Basic <credential>` inside any string | `Bearer <redacted>` |
| `user:pass@` in a URL | `<redacted>@` |
| any string longer than 2000 chars (request bodies, params) | first 2000 chars + `… (truncated)` |
| LLM `system` / `user` / `response` | cut to 500 / 500 / 2000 chars (original lengths kept in `*_len`) |

Key names are matched case-insensitively and exactly, so `tokens_prompt` and `monkey=1` are
untouched. Redaction is pattern-based: a secret under an unlisted name (`sessionid=…`,
`X-Custom-Auth`) or pasted free-form into a chat prompt is **not** caught. Extend
`SENSITIVE_HEADERS` / `SENSITIVE_KEYS` / `_SECRET_NAMES` in `stores.py` when you meet one.

---

## Traffic

```python
class TrafficRecord:
    id: str                 # traf_<10 hex>
    at: str                 # ISO UTC, when the request started
    source: str             # crawler | owasp | versions | shodan_client | cve_lookup | reports_push | ...
    method: str
    url: str                # redacted
    status_code: int | None # None = no response (see error)
    duration_ms: int        # request start -> response body fully read / closed
    req_bytes: int          # request body bytes
    resp_bytes: int         # response body bytes as received on the wire
    scope_verdict: "in_scope" | "out_of_scope" | "bypass_on" | "no_scope_check"
    error: str | None
    content_type: str | None
    user_agent: str | None
    # extras
    scope_match: bool | None     # did the URL match the scope loaded at request time? None = no scope loaded
    req_headers / resp_headers: dict | None    # sensitive values redacted
    req_body: str | None                       # redacted + truncated; response bodies are never stored
```

### Hooking clients (`http_hook.py`)

**Preferred, for all new code**, build the client through the factory:

```python
from modules.audit.http_hook import instrumented_client

async with instrumented_client("sqli_scanner", timeout=10.0, trust_env=False) as client:
    await client.get(url, headers={"x-recon-scope-verdict": "in_scope"})
```

Hook a client you already have: `install(client, "crawler")` (idempotent; also accepts a
sync `httpx.Client`). Both add one request and one response event hook, existing hooks are
kept, and wrap `client.send` so connect errors and timeouts, which never reach a response
hook, are still recorded (`status_code: null`, `error` set).

The response hook does **not** read the body. It counts bytes as your code consumes the
stream and writes the record when the response is closed, so streaming callers (the
crawler's size-capped reads) behave exactly as before.

**Process-wide auto-hook.** Mounting `routes/audit.py` calls `http_hook.install_global()`,
which patches `httpx.AsyncClient.__init__` so clients that existing modules construct
themselves are hooked too, labelled from the constructing module (`SOURCE_HINTS`).
Set `RECON_AUDIT_AUTOHOOK=0` to turn this off and rely on explicit `install` /
`instrumented_client` only. Loopback calls to the suite's own `/api/*` (finding pushes) are
labelled `reports_push`.

### Scope verdict, read this before trusting the column

The hook cannot know whether the caller scope-checked a request. Precedence:

1. `x-recon-scope-verdict` request header (the hook reads it, then **strips it before the
   request is sent**; `x-recon-audit-source` works the same way for a per-request source label)
2. scope bypass active → `bypass_on`
3. `default_verdict=` passed to `install` / `instrumented_client`
4. third-party / internal sources (`shodan_client`, `cve_lookup`, `llm`, `reports_push`, `mcp_client`) → `no_scope_check`
5. otherwise → `in_scope`, **an assumption, not a verification**

Because (5) is a guess, each record also carries `scope_match`: the hook's own check of the
URL against the scope loaded at that moment (URL prefix or host match). A row with
`scope_verdict: in_scope` and `scope_match: false` is flagged with a red `!` in the UI.
Callers that do scope-check should send the header so the verdict is a fact.

---

## Commands

```python
class CommandRecord:
    id: str                 # cmd_<10 hex>
    at: str
    actor: "user" | "agent" | "scheduled" | "system"
    source: str             # frontend | mcp | api | cli
    action: str             # scanners.sqli, reports.mark, scope.load, scope.bypass.enable, ...
    target: str
    params: dict            # redacted
    result_summary: str     # "started job job_abc", "created mrk_…", "failed: …"
    status: "ok" | "error" | "denied"
    workspace_id: str | None
    duration_ms: int | None # extra: handler wall time
```

Routes are **not** auto-hooked. Add the decorator *below* the router line:

```python
from modules.audit import audit_command, log_command

@router.post("/sqli")
@audit_command("scanners.sqli")
async def sqli(body: SqliBody): ...

@router.post("")                                   # routes/scope.py
@audit_command("scope.load", target="owner")
def post_scope(body: ScopeBody): ...

@router.post("/bypass")
@audit_command(lambda p: "scope.bypass.enable" if p["enabled"] else "scope.bypass.disable",
               target="reason")
def post_bypass(body: BypassBody): ...

@router.post("/{name}")                            # placeholders are filled from params
@audit_command("scanners.{name}", source="frontend")
async def run(name: str, body: dict): ...
```

What the decorator does:

* works on sync and async handlers; `functools.wraps` keeps the signature FastAPI inspects
* `params` = pydantic bodies dumped + scalar path/query params; `target` = first non-empty of
  `target, url, domain, host, endpoint, query, q, path, finding_id, mark_id, job_id, id, name`
  (override with `target="field"` or a callable)
* `result_summary` / `status` from the return value: `{"job_id": …}` → `started job …`;
  `{"id" | "mark_id" | "finding_id": …}` → `created …`; `{"ok": false}` / `{"error": …}` or a
  response object with status ≥ 400 → `error` (`denied` for 401/403 and scope refusals).
  Pass `summary=lambda result: …` for custom text.
* exceptions are recorded (`denied` for 401/403/`ScopeViolation`/scope-refusal messages,
  otherwise `error`) and **re-raised untouched**
* a `Request` parameter, if the handler has one, may carry `x-recon-actor`,
  `x-recon-source`, `x-recon-workspace` headers that override the defaults
* requests rejected by validation (422) never reach the handler and are not logged

Manual logging, e.g. inside `mark_finding` or an MCP tool:

```python
log_command("reports.mark", target=finding.target, params={"kind": kind},
            result_summary=f"created mark {mark_id}", status="ok")

with audit_context(actor="agent", source="mcp"):   # default actor/source for everything inside
    await run_tool(...)
```

Today only this module's own mutating routes are decorated (`audit.export`, `audit.purge`).
The other routers are owned elsewhere; each needs the one-line decorator shown above.

---

## LLM Records

```python
class LLMRecord:
    id: str                 # llm_<10 hex>
    at: str
    backend: str            # openai | mcp | none | dry_run
    model: str              # OPENAI_MODEL, "mcp", or "dry-run"
    source: str             # chat | ai_triage_sqli | ai_triage_xss | ai_summary_port | ai_judge | ai_generate | other
    system: str             # <= 500 chars
    user: str               # <= 500 chars
    response: str           # <= 2000 chars
    tokens_prompt: int | None
    tokens_completion: int | None
    duration_ms: int
    stream: bool
    error: str | None
    # extras
    system_len / user_len / response_len: int   # lengths before truncation
    context_chips: int                          # "[context]" blocks found in the system prompt
```

### The edit to `backend/llm.py`

It is more than one line, because the old `ask_llm` had several return paths (string and stream, per backend) and discarded
token usage. Four changes:

1. `import contextvars`, `import time`
2. module level: `_llm_record_hook = None` and `_llm_usage_sink` (a `ContextVar`)
3. `_openai_complete`: three lines copying `data["usage"]` into the sink when one is set
4. the existing function is renamed `_ask_llm_impl` (body untouched) and a new `ask_llm`
   wrapper with the same signature plus an optional `source=` keyword calls it, then calls
   the hook once per completion or failure. Streams are teed: the record is written when the
   caller has consumed (or abandoned) the stream.

With `_llm_record_hook is None` the wrapper is a straight pass-through. Importing
`modules.audit` assigns `llm._llm_record_hook = record_llm`. The hook receives keyword
arguments `system, user, response, error, duration_ms, backend, model, stream, source,
caller, tokens_prompt, tokens_completion`; exceptions it raises are caught in `llm.py`.

Label new call sites explicitly:

```python
verdict = await ask_llm(system, user, source="ai_triage_sqli")
```

Without `source=` the label is derived from the calling module (`routes.chat` → `chat`,
see `LLM_CALLER_HINTS`), falling back to `other`.

Token counts are only known for non-streamed OpenAI-backend calls. Streamed, MCP and
dry-run calls record `null`.

---

## API (`/api/audit`)

| Method + path | Query | Returns |
|---|---|---|
| `GET /api/audit` | | per-stream counts / sizes, hook status |
| `GET /api/audit/traffic` | `source, since, until, status, q, method, verdict, limit, offset` | `{records, count, total}` newest first |
| `GET /api/audit/commands` | `action, actor, source, status, since, until, q, limit, offset` | same |
| `GET /api/audit/llm` | `source, backend, model, since, until, q, limit, offset` | same |
| `GET /api/audit/traffic/stats` | `since, until` | by source, by status class, by verdict, last-hour throughput |
| `GET /api/audit/commands/stats` | `since, until` | by action, by status, by actor |
| `GET /api/audit/llm/stats` | `since, until` | by backend / source / model, token sums, avg duration |
| `GET /api/audit/export` | `stream, format=jsonl\|csv, since, until` | file download (chronological) |
| `DELETE /api/audit/{stream}` | `older_than_days=N, confirm=DELETE` | `{removed, kept, files_removed, cutoff}` |

`limit` defaults to 100 (max 5000). `total` is the size of the whole log, not of the filtered
set. Bad filters return 400. CSV cells that start with `= + - @` are prefixed with `'` so
payload URLs cannot run as spreadsheet formulas. Purge without `confirm=DELETE` returns 400
and deletes nothing; `older_than_days=0` empties the stream. Exports and purges are
themselves written to the Commands log.

---

## Frontend

Three tabs, **Traffic**, **Commands**, **LLM Records**, built on one log viewer
(`createLogView` in `traffic.js`): filter bar, stat chips, table, auto-refresh every 10 s
while the tab is visible (toggle + manual refresh), JSONL/CSV export of the selected time
range, "Load more" in pages of 200. Clicking a row (or Enter on a focused row) opens a side
panel with the full record and copy buttons; Esc closes it. Redaction and truncation markers
are highlighted. All record text is inserted as text nodes, never as HTML. Styles are
injected once as `.aud-*` rules.

The LLM tab shows a spend estimate when a call has token counts and its model is in the
`PRICES` table in `llm_records.js` (gpt-4o-mini, gpt-4o; USD per 1M tokens, dated model ids
match by prefix). **Indicative only**, a hardcoded reference, not a bill.

---

## Configuration

| Variable | Default | Effect |
|---|---|---|
| `RECON_AUDIT_DIR` | `<RECON_REPORTS_DIR or reports>/audit` | where the three logs live |
| `RECON_AUDIT_TRAFFIC_MAX_MB` | 50 | traffic rotation cap |
| `RECON_AUDIT_COMMANDS_MAX_MB` / `RECON_AUDIT_LLM_MAX_MB` | 20 | rotation caps |
| `RECON_AUDIT_AUTOHOOK` | 1 | `0` disables the process-wide httpx patch |
| `RECON_AUDIT_CAPTURE_BODY` | 1 | `0` stops storing request bodies |
| `RECON_AUDIT_CAPTURE_HEADERS` | 1 | `0` stops storing request/response headers |

---

## Known gaps

* **Subprocess scanners are invisible to Traffic.** `tools/scanners/*` and `tools/fuzzer`
  run as separate processes (some on raw sockets); in-process httpx hooks cannot see them.
  Covered today: crawler, OWASP checks, version scanner, Shodan and CVE clients, finding
  pushes, the OpenAI backend, the MCP tool client. Starting those scans shows up in
  Commands once their routes are decorated.
* **Commands coverage is opt-in** and currently limited to the audit routes themselves.
* **`scope_verdict: in_scope` is assumed** unless the caller sends the header; cross-check
  with `scope_match`.
* **A response that is never closed is never recorded** (httpx closes on `.read()` and on
  context exit, so this needs a leaked response).
* **The logs can be purged through the API** and are plain files; they are an operator's
  review trail, not tamper-evident evidence.
* Sync `httpx.Client` instances are hooked only by an explicit `install()`; the global
  patch covers `AsyncClient` only.
