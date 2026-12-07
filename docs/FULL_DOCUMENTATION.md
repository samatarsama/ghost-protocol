# Ghost Protocol

2026-12-07

Full technical reference for the self-hosted reconnaissance and AI-assisted pentesting platform. 21 API prefixes, 23 tabs, 87 MCP tools, strict scope enforcement with an audit trail.

## What Ghost Protocol is

Ghost Protocol is a self-hosted platform for authorized security reconnaissance and penetration testing in vulnerability-disclosure and bug-bounty engagements. It combines passive reconnaissance, active scanners, a read-only crawler with a searchable index, HTTP request inspection in the style of a proxy repeater, a detection-oriented module framework, structured reporting, and an autonomous AI runner. A web UI with 23 tabs sits on 21 API prefixes; the Model Context Protocol server exposes 87 tools to external agents.

### Design principles

- **Scope first, always.** Every network-touching operation passes through a strict, literal scope check. Subdomains of an authorized host are not automatically in scope. A time-boxed bypass exists for live engagement work; every activation is written to an audit log.
- **Detection over weaponization.** The suite finds vulnerabilities and audits configuration; it does not ship working exploits, payload generators or post-exploitation tooling. Weaponization belongs in Metasploit or a similar tool on the operator's own terminal.
- **Everything is auditable.** Three audit streams, Traffic, Commands and LLM Records, capture every HTTP request, tool invocation and LLM call, with secret redaction applied before storage.
- **Local-first.** No cloud, no billing, no telemetry. The platform runs entirely on the operator's own machine; the only outbound traffic is what the operator directs at authorized targets.
- **Agent-controllable.** The MCP interface lets an external AI (Codex, Claude Desktop, any MCP client) orchestrate the suite end-to-end, under the same scope boundaries that bind a human user.

### What it is not

- It is not an exploit framework. The module system refuses to load modules declared as exploits, payloads, post-exploitation or credential brute-force.
- It is not a credential-harvesting tool. Scanners detect weak authentication configurations; they do not collect credentials.
- It is not a stealth or evasion platform. Rate limits, User-Agent strings and scope checks are visible to any sensible WAF and there by design.
- It is not a replacement for human judgment. Every AI suggestion is reviewed by the operator before any destructive action.

## Installation

Ghost Protocol runs on Python 3.10 or newer. There is no database dependency; all storage is JSONL plus one SQLite file for the search index.

### Quick start

```bash
tar -xzf ghost_protocol.tar.gz\ncd ghost_protocol\npip install -r requirements.txt\nbash scripts/start.sh
```

Open `http://127.0.0.1:8900/` in a browser.

### Requirements

| Item | Value |
| --- | --- |
| Python | 3.10 or newer |
| Core packages | `fastapi`, `uvicorn[standard]`, `httpx`, `pydantic`, `python-multipart`, `cryptography` |
| Operating system | Linux and macOS tested; Windows untested for the subprocess-based scanners |
| Disk | Under 10 MB for code, plus audit logs that grow with usage |
| Outbound network | Whatever the operator directs at authorized targets; no telemetry |

### First-time setup

1. **Scope tab**: load the example scope (loopback only) or paste your own JSON. Nothing in the suite will contact a target that is not in scope.
2. **Workspaces tab**: create a workspace for the engagement and activate it; the workspace can carry its own scope reference that loads automatically on activation.
3. **Engagements tab**: create an engagement, add goals manually or click **AI Compose** to have the LLM draft them from a one-line description. All proposed targets are validated against scope.
4. **Work the engagement**: Recon → Dorks → Scanners → Modules → Repeater → Reports. Mark findings for deeper testing as you go. When ready, use AI Deep Dive on the marked set for prioritization and an attack-chain analysis.

## Architecture

Ghost Protocol is a FastAPI backend with a vanilla HTML/CSS/ES-module frontend served as static files. No build step, no npm. Storage is append-only JSONL under `reports/` plus a SQLite FTS5 database for the crawler's search index.

### Layout

```
ghost_protocol/\n├── README.md\n├── requirements.txt\n├── scripts/\n│   ├── start.sh              one-shot starter\n│   ├── e2e_test.py           end-to-end acceptance test\n│   ├── mcp_stdio.sh          MCP server launcher for external agents\n│   └── codex_mcp_config.example.json\n├── scope/\n│   └── example.json          loopback-only safe defaults\n├── reports/                  findings, marks, audit, snapshots, search.db\n├── frontend/                 SPA: index.html + app.js + 23 tab modules\n├── backend/\n│   ├── app.py                FastAPI entry point, defensive router imports\n│   ├── scope.py              scope + bypass + ScopeViolation\n│   ├── llm.py                OpenAI + MCP-stdio LLM client\n│   ├── jobs.py               asyncio background job registry\n│   ├── mcp_server.py         stdio JSON-RPC MCP server\n│   ├── mcp_tools.py          87 MCP tool definitions\n│   ├── routes/               18 FastAPI routers\n│   └── modules/\n│       ├── recon/            subdork wrapper, orchestrator, dorks (229)\n│       ├── intel/            Shodan, version scanner, CVE DB, CVSS\n│       ├── search/           crawler, parser, indexer, FTS5 store, snapshots\n│       ├── owasp/            A01–A10 checks + orchestrator\n│       ├── modkit/           detection-only module framework + 14 modules\n│       ├── repeater/         HTTP replay store, sender, curl import/export\n│       ├── reports/          findings store, marking, HTML/MD/JSON export, AI deep dive\n│       ├── engagements/      engagement model, goals, progress\n│       ├── workspaces/       workspace isolation + activation\n│       ├── assets/           unified asset inventory + graph\n│       ├── notifications/    event bus + SSE\n│       ├── audit/            Traffic + Commands + LLM Records stores + hooks\n│       ├── ai_runner/        autonomous engagement runner\n│       ├── skills_manifest/  read-only capability registry\n│       └── settings/         env-var inventory\n└── tools/\n    ├── fuzzer/               standalone HTTP fuzzer CLI\n    └── scanners/             port, sqli, xss, prompt-injection CLIs
```

### How the layers fit together

- **Frontend** calls the backend over HTTP; it never touches a target directly.
- **FastAPI routers** are thin: they validate input, check scope, and hand off to a module.
- **Modules** carry the actual logic. Each module owns its storage files and tests.
- **Scanners and the fuzzer under ****`tools/`** are standalone Python CLIs. The backend wraps them with `asyncio.create_subprocess_exec` so their argparse interfaces stay independently usable from a terminal.
- **The scope module is called before every target-bound request**: called by routes, by module orchestrators, and by the AI runner's dispatcher. Nothing bypasses this check except the explicit, audited, time-boxed operator bypass.
- **The audit module hooks httpx at import time** so every HTTP request made by any in-process module lands in Traffic without the module needing to know.
- **The MCP server is a stand-alone stdio process** that wraps the backend's HTTP API; it is launched by an external agent and talks to the backend over `127.0.0.1`.

## Scope: the central safety model

Every network-touching operation refuses to run against anything that is not explicitly authorized. Scope enforcement is the one invariant the rest of the platform depends on.

### Scope file shape

```json
{\n  \"owner\": \"researcher@example.com\",\n  \"authorized_at\": \"2026-12-07\",\n  \"notes\": \"Acme VDP window, external perimeter only\",\n  \"hosts\": [\"acme.co\", \"www.acme.co\", \"tv.acme.co\", \"10.0.0.0/24\"],\n  \"ports\": [80, 443, \"8000-9100\"],\n  \"url_prefixes\": [\"https://www.acme.co/\", \"https://tv.acme.co/\"]\n}
```

### Matching rules

- **Hosts** match exactly or by CIDR. `example.com` does not cover `api.example.com`; each subdomain must be listed on its own. IPs can be listed as CIDR blocks (`10.0.0.0/24`).
- **Ports** match exactly (`443`) or by range string (`\"8000-9100\"`). An empty ports list blocks the port scanner entirely.
- **URL prefixes** match by string prefix. `https://www.``acme.c``o/` covers everything under the domain; an `http://` entry does not cover `https://` and vice versa.
- A target is in scope only if every provided field (host, port, URL) matches at least one rule.

### Strict literal design

Loose matching is a safety hazard in authorized testing. A wildcard `*.example.com` in a scope file would quietly include every subdomain the recon layer discovers, including ones the researcher has no permission for. Ghost Protocol therefore requires each subdomain to be added explicitly as it is discovered. This is slower but defensible.

### The bypass switch

For live engagements where scope changes faster than the JSON file can be edited, scope enforcement can be turned off for a bounded time.

- The Scope tab holds the bypass control. The operator types `SKRU AV` (Norwegian for \"turn off\") to confirm and sets a duration. The server refuses activation without that literal confirmation string and without a non-empty reason.
- Maximum duration is 480 minutes (8 hours), overridable with `RECON_BYPASS_MAX_MINUTES`.
- While active: a red pulsing banner spans the app, the scope pill in the top bar reads `BYPASS ON`, and a live countdown ticks down the remaining time. A one-click button on the banner re-enables enforcement immediately.
- Enforcement returns automatically when the timer expires; the server-side check is on every scope call, not a background timer.
- Every activation, expiry and manual re-enable is appended to `reports/scope_overrides.jsonl` with timestamp, reason and operator.
- The MCP server does not expose the bypass toggle as a tool. An AI agent cannot turn off scope by design.

### How refusal looks

An out-of-scope target returns HTTP 403 with `{\"error\": \"out_of_scope\", \"detail\": \"Host 'evil.example' is not in the authorized scope.\"}` at the route layer, or a `ScopeViolation` exception inside a module. Either way, no network request is sent.

## Tabs reference

The sidebar groups 23 tabs into four sections.

### Functions

| Tab | Purpose |
| --- | --- |
| Dashboard | Job counts, recent findings, quick actions, polls `/api/jobs` every 5s |
| Chat | Streaming conversation with the LLM, context chips for scope/recon/marked, action buttons parsed from fenced `action` blocks |
| Engagements | Create and run engagements with goals, status, progress, AI Compose and Start-with-AI buttons |
| Reports | Findings grouped by target, marked items pinned, bulk-select + AI Deep Dive, export to HTML/MD/JSON |
| AI Recon | Analytics dashboard over crawled index: stat tiles, categorization bars, analysis queue |
| AI Runner | Live monitor for autonomous engagement runs, with plan, steps, approvals, SSE feed |

### Recon & Attack

| Tab | Purpose |
| --- | --- |
| Scope | Load, validate and inspect the scope file; the bypass control lives here |
| Recon | Passive subdomain enumeration (seven sources), optional brute-force, Shodan lookups |
| Search | Crawler control and Google-like search over the FTS5 index; side panel with snapshots and observations |
| Dorks | 229 curated Google/Bing dorks across 26 categories, with domain substitution and HTML export |
| Scanners | Port, SQLi, XSS, prompt-injection, fuzzer; per-scanner forms matching the CLI flags |
| OWASP | A01–A10 category checks with one `POST /api/owasp/scan` that runs them against a URL |
| Versions | HTTP fingerprinting across 63 products, CVE mapping with A–F grading |
| Modules | 14 detection-oriented modules (Metasploit-style use/set/run) with Quick Audit batch |
| Repeater | Burp-style request builder, send, response viewer, curl import/export, diff |

### Platform

| Tab | Purpose |
| --- | --- |
| Workspaces | Multi-engagement isolation; activating a workspace loads its scope automatically |
| Assets | Unified inventory of discovered entities (domain, subdomain, IP, URL, port, component, email, API, document) with graph |
| Notifications | SSE-backed notification stream; 200-item ring buffer + JSONL history |
| Skills | Read-only manifest of 20 capabilities the suite offers |

### Audit & System

| Tab | Purpose |
| --- | --- |
| Traffic | Every HTTP request captured via httpx hook, redacted, filterable |
| Commands | Every tool invocation with actor, source, action, result |
| LLM Records | Every LLM call with prompts, response, tokens, duration, optional spend estimate |
| Settings | Read-only inventory of all env vars; sensitive values masked to `***<last-4>` |

## API reference

The backend exposes 21 route prefixes. All are loaded via defensive `try: from routes.X import router` blocks in `app.py`, so each router is optional; a missing module logs `routes.X not present yet; skipping` at boot and the rest of the suite still works.

### Route prefixes

| Prefix | Owner module | Purpose |
| --- | --- | --- |
| `/api/health` | app.py | Overall status, loaded scope, LLM backend, bypass info, active workspace |
| `/api/scope` | scope + routes.scope | Load/get/check scope; bypass toggle; scope/example |
| `/api/recon` | modules.recon + modules.intel | Subdomain enumeration, Shodan lookups, dork generation (legacy) |
| `/api/dorks` | modules.recon.dork_catalog | 229-entry catalog with categories, search, batch build, HTML/txt export |
| `/api/search` | modules.search | Crawl, query, hosts, subdomains, documents, metadata, links, overview, snapshots, compare, changes, findings |
| `/api/scanners` | tools/scanners + wrappers | portscan, sqli, xss, promptinject (plus fuzzer under this prefix) |
| `/api/owasp` | modules.owasp | Scan a URL against A01–A10, list categories |
| `/api/versions` | modules.intel.version_scanner | Fingerprint products, look up CVEs, return CVSS A–F grade |
| `/api/modkit` | modules.modkit | List modules, get options, run, batch_run, runs history |
| `/api/repeater` | modules.repeater | Save, send, replay, list sends, import/export curl, diff, from_traffic |
| `/api/reports` | modules.reports | Findings CRUD, marks, stats, export (HTML/MD/JSON), ai_analyze, ai_apply, ai_recommendations |
| `/api/engagements` | modules.engagements | CRUD, goals, status, load_scope, ai_compose, run_ai, stop_ai |
| `/api/ai_runner` | modules.ai_runner | Runs CRUD, approve, stop, SSE stream, active runs |
| `/api/workspaces` | modules.workspaces | CRUD, activate, current |
| `/api/assets` | modules.assets | List/import, graph, stats |
| `/api/notifications` | modules.notifications | List, stream (SSE), publish, mark read |
| `/api/skills` | modules.skills_manifest | Read-only capability catalog |
| `/api/settings` | modules.settings | Read-only env-var inventory |
| `/api/audit` | modules.audit | Traffic/Commands/LLM tail + stats + export + purge |
| `/api/jobs` | jobs | Async job list, detail, cancel |
| `/api/chat` | routes.chat | Non-streaming + SSE streaming chat with history |

### Response conventions

- Long-running operations return `{\"job_id\": \"job_abc\"}` immediately; poll `GET /api/jobs/{id}` until `status` is `completed` or `failed`.
- Scope violations return HTTP 403 with `{\"error\": \"out_of_scope\", \"detail\": \"...\"}`.
- Shodan 503 and NVD errors surface as 503/502 with a helpful message rather than crashing a scan.
- All list endpoints accept query filters; responses are either a bare array or `{\"items\": [...]}` depending on the module (consumers tolerate both).

## MCP integration

Ghost Protocol ships a stand-alone Model Context Protocol server (`backend/mcp_server.py`) that exposes the whole HTTP API as 87 typed tools to any MCP client. The intended use is to let Codex, Claude Desktop or a custom agent drive the suite without a browser.

### Transport

Stdio JSON-RPC 2.0, protocol version `2024-11-05`. The agent launches `scripts/mcp_stdio.sh`, which spawns `python3 backend/mcp_server.py --transport stdio --backend-mode http` with the right `PYTHONPATH` and `NO_PROXY`. The backend's FastAPI app must be running on `127.0.0.1:${PORT:-8900}` before the MCP server starts; `mcp_server.py` probes `/api/health` at startup and exits with a clear error if it is unreachable.

An optional `--transport http` mode exposes an SSE endpoint for remote clients, but stdio is the priority path and the one every example assumes.

### Tool categories (87 total)

| Category | Count | Examples |
| --- | --- | --- |
| Scope | 4 | `scope_get`, `scope_check`, `scope_example`, `scope_load` |
| Recon | 3 | `recon_subdomains`, `recon_shodan`, `recon_dorks` |
| Scanners | 5 | `scanner_portscan`, `scanner_sqli`, `scanner_xss`, `scanner_promptinject`, `scanner_fuzzer` |
| OWASP & Versions | 3 | `owasp_scan`, `version_scan`, `cve_lookup` |
| Search | 15 | `search_crawl`, `search_query`, `search_get_page`, `search_overview`, `search_snapshots`, … |
| Reports | 10 | `reports_list`, `reports_mark`, `reports_export`, `reports_ai_analyze`, … |
| Engagements | 6 | `engagement_create`, `engagement_list`, `engagement_add_goal`, `engagement_load_scope`, … |
| Workspaces | 4 | `workspace_list`, `workspace_activate`, `workspace_current`, `workspace_create` |
| Assets | 3 | `asset_list`, `asset_import`, `asset_stats` |
| Notifications | 2 | `notification_list`, `notification_publish` |
| Audit | 3 | `audit_traffic_tail`, `audit_commands_tail`, `audit_llm_tail` |
| Modkit | 5 | `modkit_list`, `modkit_run`, `modkit_batch_run`, `modkit_runs`, `modkit_get` |
| Repeater | 9 | `repeater_send`, `repeater_save`, `repeater_import_curl`, `repeater_diff`, … |
| AI runner | 7 | `ai_compose_engagement`, `ai_run_start`, `ai_run_approve`, `ai_run_stop`, `ai_active_runs`, … |
| Chat + Jobs + Skills + Settings | 8 | `chat_send`, `job_list`, `job_wait`, `skills_list`, `settings_get`, … |

Many tools are conditional: each carries a `requires_route`, and the MCP server hides it if the matching route is not mounted at the backend when the server starts.

### Pointing Codex at it

Add a block like this to Codex's MCP config and restart the client:

```json
{\n  \"mcpServers\": {\n    \"ghost-protocol\": {\n      \"command\": \"/absolute/path/to/ghost_protocol/scripts/mcp_stdio.sh\",\n      \"args\": [],\n      \"env\": {\n        \"RECON_SUITE_URL\": \"http://127.0.0.1:8900\"\n      }\n    }\n  }\n}
```

Claude Desktop's `claude_desktop_config.json` uses the same shape. Both config shells ship in `scripts/`.

### Safety through the MCP layer

- Scope enforcement runs server-side in the backend, not in the MCP server. An AI agent cannot skip scope checks by calling the MCP layer directly.
- The scope bypass toggle is deliberately NOT a tool; only a human at the Scope tab can enable it.
- Audit records every MCP tool call to Commands with `actor=\"agent\"` so the trail distinguishes agent actions from human ones.

## AI features

Ghost Protocol has three AI capabilities, each with safety invariants hard-coded into the code path.

### Chat

The Chat tab is a general-purpose LLM conversation surface with Ghost-Protocol context. Three context chips let the user attach the loaded scope, the latest recon results and the marked findings as system messages before the user's prompt. Responses stream over SSE. If the response contains fenced ```action JSON blocks, the frontend renders them as clickable buttons that call API endpoints.

The chat assistant **suggests, does not execute**. The system prompt spells this out; the assistant can propose running a scanner or marking a finding, but the user clicks to act.

### Deep Dive in Reports

The Reports tab has multi-select checkboxes and a `🧠 AI Deep Dive` button. Selected findings go to the LLM, which returns a structured JSON analysis:

| Section | What it contains |
| --- | --- |
| Prioritization | Each finding ranked 1–N with reasoning and a suggested priority |
| Attack chains | Findings grouped by combined scenario (\"CORS misconfig + exposed /api/users could allow account enumeration\") with severity |
| Follow-ups | Concrete next steps grouped by kind (scanner rerun, modkit module, repeater template, deeper crawl, manual check) |
| Mark candidates | Suggested marks with priority and a draft plan the user can edit before applying |
| Likely false positives | Findings the model thinks are not real, with reasoning |
| Summary | One-paragraph executive overview |

A focus textbox lets the user steer the analysis (\"focus on auth flows and PII exposure\").

**Analysis only.** `ai_analyze` does not mark, scan or publish anything. The user reviews and clicks `Apply selected` on `mark_candidates` to create marks. Evidence text is redacted via the audit redaction patterns before it leaves for the LLM.

### Engagement Runner

The Engagements tab has `🤖 AI Compose` and `▶ Start with AI` buttons. Compose asks the LLM to turn a one-line description into a draft engagement (name, category, goals, targets within scope). Start runs an engagement autonomously.

#### Modes

| Mode | Behavior |
| --- | --- |
| `plan_only` | Generates the full plan, writes nothing. Safest; use this to preview what the AI would do. |
| `approve_each` | Pauses before every tool call; the user approves each one. Default. |
| `autonomous_with_marks` | AI may mark findings on its own; pauses before anything else destructive. |
| `autonomous` | Runs through, pauses only on critical findings (if `pause_on_critical`) or on destructive tools. |

#### Budgets

Every run has hard caps: `max_minutes` (default 30, capped at 240), `max_llm_calls` (default 40, capped at 200) and `max_tool_calls` (default 60, capped at 300). The runner stops the loop when any cap is hit.

#### Safety invariants

- Scope is checked before every target-bound tool call. The runner uses the same `scope.require_in_scope` as human-initiated requests.
- A two-tier whitelist divides tools into SAFE (execute without approval) and DESTRUCTIVE (require approval); FORBIDDEN tools (bypass toggle, DELETE endpoints, settings, audit purge) are absent from the manifest entirely.
- `modkit_run` with `kind=\"poc\"` is treated as destructive; non-poc modkit runs are safe.
- One active run per engagement; a second start attempt returns HTTP 409.
- Stop is immediate (asyncio Task cancel); partial state is preserved with `status=stopped`.
- Every AI tool call records to Commands with `actor=\"agent\"`; every LLM call records to LLM Records via the existing hook.
- No raw code execution. LLM responses are parsed as structured JSON tool-call proposals and dispatched through the validated manifest. Nothing is `eval`-ed, nothing is shelled.

## End-to-end engagement workflow

This is a worked example against a public-broadcaster VDP, from scope to final report. The pattern applies to any authorized target.

### 1. Build the scope file

Start from the program's disclosure policy. List every in-scope domain and every URL prefix explicitly. Match the policy's exclusions by omission, since third-party-hosted services are usually excluded.

```json
{\n  \"owner\": \"you@example.com\",\n  \"authorized_at\": \"2026-12-07\",\n  \"notes\": \"VDP program, external perimeter only\",\n  \"hosts\": [\"example.no\", \"www.example.no\", \"tv.example.no\", \"api.example.no\"],\n  \"ports\": [],\n  \"url_prefixes\": [\"https://example.no/\", \"https://www.example.no/\", \"https://tv.example.no/\", \"https://api.example.no/\"]\n}
```

An empty `ports` list blocks the port scanner entirely, which matches policies that forbid port scanning.

### 2. Create a workspace and engagement

- Workspaces tab: create `Example VDP`, point `active_scope_ref` at the scope file, activate it. The top bar updates to show the workspace is current.
- Engagements tab: either enter goals manually or click `🤖 AI Compose` with a one-line description (`VDP against example.no, focus on XSS, auth and config disclosure`). The LLM proposes an engagement with goals constrained to in-scope targets; review and save.

### 3. Passive reconnaissance

Do not touch the target yet.

- **Recon tab**: enumerate subdomains across the seven passive sources (crtsh, certspotter, hackertarget, OTX, URLScan, RapidDNS, Wayback). This queries third-party intel services, not the target.
- **Dorks tab**: pick `subdomains`, `exposed_documents`, `config_files`, `api_discovery` and `source_control_exposure` for the target domain. Click Export to save the dork URLs; run each in your own browser.
- Review discovered subdomains. For each one you intend to test, add it to the scope file and reload it.

### 4. Low-impact enumeration

- **Versions tab**: scan each in-scope URL. The scanner fetches 18 well-known paths (`/robots.txt`, `/server-status`, `/phpinfo.php`, `/.well-known/security.txt`, etc.) and parses response headers, inline library paths and favicon hashes. Output: a product/version grade from A (clean) to F (critical CVEs).
- **OWASP tab**: run A01–A10 against each URL. Missing security headers, weak cookie flags, CORS misconfigurations and clickjacking land as findings.
- **Modules tab Quick Audit**: batch-run `config_audit/security_headers`, `vuln_check/cors_misconfig`, `vuln_check/clickjacking`, `vuln_check/host_header_injection`, `config_audit/cookie_flags` against each URL.

### 5. Crawl and index

- **Search tab**: start a crawl with the in-scope URLs as seeds. Rate limit 2 seconds per host, max 500 pages, max depth 3, respect robots. The crawler stores each page's content in SQLite with FTS5 search.
- **AI Recon tab**: the dashboard now shows indexed pages, categorization (api_docs / technical_docs / application_overview / changed_content / other) and an analysis queue.
- Search the index for login forms, API docs, exposed admin panels. Save observations on pages worth returning to.

### 6. Targeted active scanning

Only now, against pages identified from the crawl:

- **Scanners tab**: run SQLi and XSS scanners against URLs with query parameters. Each finding lands in Reports.
- **Repeater tab**: for each flagged finding, use `Send to Repeater` from the Traffic log to load the exact probe request. Edit it, resend, verify the behavior. This is how you confirm a PoC without running a full exploit.
- **Fuzzer**: run against a specific parameter with modest iterations (100–200) and low concurrency (2–4). Respect any rate-limit guidance in the program's policy.

### 7. Triage and report

- **Reports tab**: review findings. Multi-select the interesting ones, click `🧠 AI Deep Dive` with an optional focus phrase. Review the prioritization, attack chains and mark candidates. Edit the suggested plans, then `Apply selected` to create marks.
- Marked items get a status flow (`open → in_progress → done → dismissed`) and a notes history. Use the plan field to record your reproduction steps.
- Export: `Export HTML` produces a standalone dark-mode report with the `DEEP TEST` section pinned at the top, per-target collapsible sections and a print-friendly layout. Markdown and JSON export also available.

### 8. Submit

Send the exported HTML to the program's reported-disclosure address. Keep the workspace archived for later follow-up; the audit logs are your record of what was tested.

## Security model

Ghost Protocol is a tool for authorized security research. Its safety design protects three things: the targets (from accidental out-of-scope activity), the operator (from legal exposure through evidence of due diligence), and the operator's secrets (from leaking into logs or LLM prompts).

### Threat model

| Threat | Mitigation |
| --- | --- |
| Scanner runs against an unauthorized target | Strict literal scope check before every target-bound call; `ScopeViolation` raised before any network traffic |
| AI agent proposes out-of-scope target | Same scope check applied to agent proposals inside the AI runner's dispatcher |
| AI agent disables scope to work faster | Bypass tool is not exposed via MCP; absent from the tool manifest entirely |
| AI agent follows injection payload from a crawled page | Crawled content wrapped in an untrusted-data preface; the model is told explicitly to treat it as data |
| Secret (API key, token) leaks into audit log | Pattern-based redaction on Authorization, Cookie, `api_key=`, `token=`, Bearer, Basic, URL `user:pass@` before storage |
| Secret leaks into LLM prompt | Findings redacted before being sent to LLM for Deep Dive |
| Scope file is edited to widen unexpectedly | Every scope load records to Commands; bypass events to a dedicated audit log |
| Destructive action runs without operator knowledge | DESTRUCTIVE tier of the tool catalog requires approval; `plan_only` runs nothing at all |
| Runaway autonomous run | Three hard caps (minutes, LLM calls, tool calls) enforced per iteration; one-active-run-per-engagement constraint; immediate stop via POST |

### Redaction patterns

- Header-style keys (`Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key` and variants) → `<redacted:N bytes>`, which keeps the fact that a header existed and its length.
- Secret-style keys (`key`, `api_key`, `token`, `secret`, `password` and variants) → `<redacted>`, applies both as dict keys and inside strings like `name=value` and `\"name\":\"value\"`.
- `Bearer <token>` and `Basic <token>` credentials → masked tag.
- URL credentials `user:pass@host` → masked tag.
- Strings over 2000 characters → truncated with marker; LLM fields capped at 500 (system), 500 (user), 2000 (response).

Redaction happens before storage and before any string leaves the box for an LLM backend. A secret under a key not on the list, or pasted freeform into a prompt, is not caught, so operators should treat the audit log as reviewable, not tamper-evident.

### What the AI can and cannot do

**Can:**

- Propose and execute any tool in the SAFE tier (reading reports, running scanners with scope-checked targets, querying the search index, sending requests through the Repeater against in-scope URLs).
- Mark findings and update marks when the mode is `autonomous_with_marks` or higher.
- Compose draft engagements from a description.
- Analyse findings and propose follow-ups.
- Publish notifications to the user.

**Cannot:**

- Disable scope enforcement.
- Call any DELETE endpoint.
- Change settings.
- Purge audit logs.
- Run modkit modules of kind `exploit`, `payload`, `post_exploitation` or `credential_bruteforce` (the registry refuses to load them in the first place).
- Exceed its budget caps.
- Run two concurrent operations on the same engagement.

## Testing and verification

Each module carries its own unit tests next to its code. The suite also ships an end-to-end script that boots the whole stack against a deliberately vulnerable local server.

### Per-module unit tests

| Module | Tests | Covers |
| --- | --- | --- |
| modules.reports | 21 | dedup, mark note history, filter combos, HTML/MD/JSON export |
| modules.recon | 24 | subdork wrapper, orchestrator, Shodan client with MockTransport, scope refusal |
| modules.recon.tests_dorks | 30 | catalog coverage, filters, domain substitution, scope refusal |
| modules.intel | 50 | version detection per source, favicon hash, CVE lookup with cached NVD, CVSS bucketing |
| modules.owasp | 13 | per-check with mocked httpx, scope refusal, source mapping |
| modules.search | 44 | scope refusal, robots enforcement, canonicalization, FTS5, snapshot compare |
| modules.modkit | 20 | registry refuses forbidden kinds, per-module behavior, option validation |
| modules.repeater | 22 | scope refusal returns result (never raises), curl import/export, diff |
| modules.engagements | 65 | CRUD, status transitions, goal attach, workspace filter, archive |
| modules.workspaces + assets + notifications | 43 | CRUD, dedup, activation, import sweep, SSE fan-out |
| modules.audit | 47 | each store, rotation, redaction, HTTP hook, command decorator, LLM hook |
| modules.ai_runner | 24 | tool validation, budget, scope mandatory, stop/approve, planner retry |
| modules.reports.tests_deep_dive | 14 | valid-JSON parse, retry on malformed, redaction before sending, unavailable path |
| tests_mcp | 56 assertions | initialize, tools/list, each tool call with MockTransport |

Run all: `cd backend && for m in modules.reports modules.recon modules.recon.tests_dorks modules.intel modules.owasp modules.search modules.modkit modules.repeater modules.engagements modules.workspaces modules.assets modules.notifications modules.audit modules.ai_runner modules.reports.tests_deep_dive; do python3 -m unittest $m -v; done`

The MCP test harness uses plain `test_*` functions with its own runner, so it is run as a script: `python3 backend/tests_mcp.py`.

### End-to-end acceptance test

`scripts/e2e_test.py` spins up a vulnerable local server, a mock OpenAI server, and the full Ghost Protocol stack. It walks through 21 numbered steps: scope load, scope check, dorks, subdomain enumeration, each scanner, finding push, reports list, mark create, mark patch, HTML export, Markdown export, chat sync, chat streaming. The scorecard at the end flags any failure; non-zero exit for critical failures.

Run: `python3 scripts/e2e_test.py`

### Boot check

The quickest verification that everything is wired:

```bash
cd ghost_protocol\nNO_PROXY=127.0.0.1,localhost LLM_DRY_RUN=1 uvicorn app:app --app-dir backend --host 127.0.0.1 --port 8900
```

The log should show 18 `mounted routes.X` lines. `curl -s http://127.0.0.1:8900/openapi.json | python3 -c \"import sys,json;print(len(json.load(sys.stdin)['paths']))\"` should return around 90.

## Extending the suite

Ghost Protocol is built to be extended. Four extension points cover the common additions.

### Add a modkit module

Drop a Python file in `backend/modules/modkit/catalog/`. Minimum shape:

```python
from modules.modkit.base import Module, ModuleMeta, Option, ModuleResult\n\nclass MyCheck(Module):\n    META = ModuleMeta(\n        id=\"vuln_check/my_new_check\",\n        name=\"My new check\",\n        description=\"Checks whether the endpoint reflects an injected X-Debug header.\",\n        kind=\"vuln_check\",         # must be in ALLOWED_KINDS\n        severity=\"medium\",\n        references=[\"CWE-20\"],\n        options=[Option(name=\"URL\", kind=\"url\", description=\"Target URL\")],\n    )\n\n    async def run(self, ctx):\n        url = ctx.options[\"URL\"]\n        r = await ctx.http.get(url, headers={\"X-Debug\": \"recon-probe-123\"})\n        if \"recon-probe-123\" in r.text:\n            return ModuleResult(status=\"vulnerable\", summary=\"X-Debug reflected\",\n                                evidence={\"snippet\": r.text[:200]})\n        return ModuleResult(status=\"not_vulnerable\", summary=\"No reflection\")
```

The registry auto-discovers it on next boot. If you declare `kind=\"exploit\"` or any other forbidden kind, the registry logs a loud `REFUSED` line and skips the file.

### Add an MCP tool

In `backend/mcp_tools.py`, add a handler and append to the `TOOLS` list. Each tool is a dict with `name`, `description`, `inputSchema` (JSON Schema), `handler` (async callable), and `requires_route` (the backend path that must exist for the tool to be exposed).

```python
async def _my_new_tool(be, a):\n    return await be.post(\"/api/mything\", json=_prune(a, \"field1\", \"field2\"))\n\nTOOLS.append({\n    \"name\": \"my_new_tool\",\n    \"description\": \"Short, agent-readable description of what it does.\",\n    \"inputSchema\": {\"type\": \"object\", \"properties\": {\n        \"field1\": {\"type\": \"string\"}, \"field2\": {\"type\": \"integer\"}}, \"required\": [\"field1\"]},\n    \"handler\": _my_new_tool,\n    \"requires_route\": \"/api/mything\",\n})
```

Restart the MCP server for the new tool to appear in `tools/list`.

### Add a frontend tab

1. Create `frontend/tabs/mytab.js` exporting `renderMyTab(view)`. Inject your own `.mt-*` CSS block; do not touch the shared `style.css`.
2. Add `import { renderMyTab } from \"/tabs/mytab.js\";` and `mytab: renderMyTab` in `frontend/app.js`'s `ROUTES` map.
3. Add `<li><a href=\"#mytab\" data-tab=\"mytab\"><span class=\"ico\">&#9881;</span><span class=\"lbl\">My Tab</span></a></li>` in the appropriate sidebar section in `frontend/index.html`.

### Add a scanner CLI

Standalone scanners live in `tools/scanners/`. Each is a single Python file with argparse that takes `--scope`, `--i-have-permission`, `--output` and its own target options. See `tools/scanners/sqli_scanner.py` for the template. Wrap it in a FastAPI route under `/api/scanners/<name>` that spawns the CLI via `asyncio.create_subprocess_exec` with a temp scope file.

### Extend the source literal

When you add a finding source, add the literal string to `backend/modules/reports/models.py` (`Source` Literal) and `backend/routes/reports.py` (`_VALID_SOURCES`). Without this, `POST /api/reports/finding` rejects it with a 422 and the finding falls into `pending_findings.jsonl` instead of the main store.

## Known limitations

The platform is honest about what it does not do well; be explicit about these when scoping an engagement.

### Detection quality

- **SQLi scanner** uses response-length deltas (boolean), timing (time-based) and DB error signatures. False positives are possible against dynamic pages; false negatives against databases that mask syntax errors.
- **XSS scanner** detects reflection in the response body but does not execute JavaScript. It cannot confirm exploitability; raw reflection is a strong signal, not a proof.
- **Prompt-injection scanner** is heuristic. An endpoint that echoes user input will flag heavily; verify every hit by hand.
- **Version/CVE fallback index** was written from documentation and should be treated as leads, not confirmation. The NVD cache is authoritative when `NVD_API_KEY` is set.
- **Favicon hash table** holds a small set; a miss just means \"no match\" not \"not a known product\".
- **Shodan CVE matches** are banner-inferred and carry `verified: false`. They are starting points for verification, not final findings.

### Scope

- Scope matches hosts literally or by CIDR. `example.com` does not cover subdomains; this is by design but increases manual work.
- Scope is checked by hostname. An in-scope hostname that resolves to an internal IP is still fetched, so if that matters for your engagement, list IPs rather than names.
- Scope state is in-memory. A server restart clears the current scope; reload it before resuming.

### Platform

- **Job registry is in-memory.** A restart clears in-flight job state; completed jobs are logged to `reports/jobs.jsonl` for review.
- **Current workspace** and **current scope** are both in-memory globals; they persist on disk and reload on next boot only via `scope/current.json`.
- **Windows** is untested for the subprocess-based scanners under `tools/`. The FastAPI backend itself runs on any Python 3.10+ platform.
- **Behind an outbound proxy**, passive recon sources (crt.sh, Shodan, NVD) will fail. The job still completes and records source errors; set `NO_PROXY=127.0.0.1,localhost` for local traffic.

### Audit

- **Redaction is pattern-based.** Secrets under unlisted key names, or pasted freeform into prompts, are not caught. Treat audit logs as reviewable, not tamper-evident.
- **Subprocess scanners bypass the httpx auto-hook.** Their traffic is not in the Traffic stream; their findings still land in Reports via the normal flow.
- **LLM token counts** appear only for non-streamed OpenAI calls. Streamed, MCP and dry-run calls record null.

### Frontend

- No visual regression test suite. Modules inject their own CSS; theme consistency is maintained by convention.
- Mobile layout works but is not the primary target.

### Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `OPENAI_API_KEY` | unset | Enables LLM features |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible base |
| `OPENAI_MODEL` | `gpt-4o-mini` | Model name |
| `LLM_BACKEND` | auto | `openai` or `mcp` |
| `MCP_SERVER_CMD` | unset | Shell command for MCP-stdio LLM backend |
| `LLM_DRY_RUN` | 0 | 1 returns placeholder without hitting any model |
| `SHODAN_API_KEY` | unset | Required for any Shodan endpoint |
| `NVD_API_KEY` | unset | Lifts NVD rate limit |
| `NVD_RATE_LIMIT` | 5 or 50 | Requests per 30s (5 unkeyed, 50 keyed) |
| `RECON_NVD_OFFLINE` | 0 | 1 skips NVD, uses fallback only |
| `NO_PROXY` | unset | Keep `127.0.0.1,localhost` for local traffic |
| `RECON_REPORTS_DIR` | `reports/` | Override reports storage directory |
| `RECON_SCANNERS_DIR` | `tools/scanners/` | Override scanner CLI location |
| `RECON_FUZZER_PATH` | `tools/fuzzer/fuzzer.py` | Override fuzzer CLI location |
| `RECON_SEARCH_DB` | `reports/search.db` | Override crawler SQLite path |
| `RECON_SCOPE_PATH` | `scope/current.json` | Override current-scope file |
| `RECON_BYPASS_MAX_MINUTES` | 480 | Hard cap on scope bypass duration |
| `RECON_AUDIT_AUTOHOOK` | 1 | 0 disables automatic httpx patching |
| `RECON_AUDIT_CAPTURE_BODY` | 1 | 0 omits request bodies from Traffic |
| `RECON_AUDIT_CAPTURE_HEADERS` | 1 | 0 omits request headers from Traffic |
| `RECON_AUDIT_TRAFFIC_MAX_MB` | 50 | Rotation cap for Traffic log |
