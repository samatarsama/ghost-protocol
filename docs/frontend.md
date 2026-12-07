# Recon Suite, Frontend

Single-page web app (vanilla HTML + CSS + ES modules). **No build step, no npm, no CDN**, fully offline-capable. Served statically by the FastAPI backend at `/`.

## Files
```
frontend/
  index.html         app shell: sidebar, top bar, main pane
  style.css          dark-first theme (CSS vars), respects prefers-color-scheme, mobile <800px
  app.js             router (hash-based), shared API client, top bar/health, toasts, markdown, job polling
  tabs/dashboard.js  job counts, findings count, quick actions (polls /api/jobs every 5s)
  tabs/scope.js      paste/upload/validate scope, load example, test-target checker
  tabs/recon.js      subdomain enumeration + Shodan lookup
  tabs/scanners.js   per-scanner cards (port, sqli, xss, promptinject, fuzzer)
  tabs/reports.js    findings grouped by target, marked-for-testing section, export
  tabs/chat.js       streaming SSE chat, context chips, suggested actions, markdown
```

## Serving (backend must do)
- Mount `frontend/` as static at `/`, with `index.html` as the root document.
- ES modules load with **absolute paths** (`/app.js`, `/tabs/dashboard.js`, `/style.css`), so serve them at those exact paths with `Content-Type: application/javascript` for `.js`.

---

## API contract the frontend expects

The backend routes are currently empty, this is the contract the frontend was built against. Every endpoint fails **gracefully**: a `404` (or network error) renders a clean "module not loaded yet" notice instead of breaking the UI.

### Health / top bar
- `GET /api/health` → `{ "scope_loaded": bool, "scope": {owner,...}|null, "llm": { "backend": str, "status": "ok|degraded|loading|down", "model": str } }`
  - Top bar reads `scope_loaded`, `scope.owner`, and `llm.status`/`llm.backend`. All fields optional; missing → "unknown".

### Jobs (async task model)
- `GET /api/jobs` → `[ { id, type, target, status, progress, created } ]` (array, or `{jobs:[...]}`)
  - `status` ∈ `queued | running | done | error` (synonyms normalized: complete/finished→done, failed→error, pending→queued).
- `GET /api/jobs/{id}` → `{ id, status, progress, result, error }`
  - Frontend polls this until `status` is done/error. `result` holds the payload (shape depends on job type, see below).

### Scope
- `GET /api/scope` → current scope object (or `{scope:{...}}`), or 404 if none.
- `POST /api/scope` (body = scope JSON) → `{ ok: bool, scope: {...}, errors: [str] }`. `ok:false` or non-empty `errors` → shown as validation failure.
- `GET /api/scope/example` → example scope JSON (optional; frontend has a built-in fallback if 404).
- `POST /api/scope/check` body `{ target: "host|port|url" }` → either
  `{ fields: { host: bool, port: bool, url: bool } }` **or** `{ in_scope: bool }`. Green = true, red = false.

Scope object shape the frontend renders:
```json
{ "owner": "...", "engagement": "...",
  "in_scope":  { "domains": [...], "hosts": [...], "urls": [...], "ports": [...] },
  "out_of_scope": { "domains": [...], "hosts": [...] },
  "notes": "..." }
```

### Recon (owned by recon agent)
- `POST /api/recon/subdomains` body `{ domain, sources:[...], brute: bool, resolve: bool }` → `{ job_id }` (or inline result).
  - `sources` mirror `subdork.py`: `crtsh, certspotter, hackertarget, otx, urlscan, rapiddns, wayback`.
  - Job `result`: `{ subdomains: [ { host, ips:[...], sources:[...] } ] }` **or** `{ found: { "host": ["source"] } }`.
- `POST /api/recon/shodan` body `{ target: "host|ip" }` → `{ job_id }`.
  - Job `result`: `{ services: [ { port, transport, product, version } ] }` (falls back to raw JSON dump otherwise).

### Scanners (owned by scanner agent)
- `POST /api/scanners/{name}` where `name` ∈ `portscan | sqli | xss | promptinject | fuzzer`.
  - Body keys = CLI-style flag names. Per scanner:
    - `portscan`: `{ target, ports, rate, udp }`
    - `sqli`: `{ url, param, technique, level }`
    - `xss`: `{ url, param, context, blind }`
    - `promptinject`: `{ endpoint, field, payloadset }`
    - `fuzzer`: `{ url, wordlist, threads, mc }`
  - → `{ job_id }` (or inline result). Job `result`: `{ findings: [ { severity, title, target, snippet } ] }`
    (`severity` ∈ critical/high/medium/low/info).

### Reports (owned by reports agent)
- `GET /api/reports` → `[finding]`, or `{ findings: [...] }`, or `{ by_target: { "target": [finding] } }`.
  - finding: `{ source, target, severity, title, snippet }`.
- `POST /api/reports/mark` body `{ target, kind, note, source, severity, title }` → `{ id }`. Flags an item for deeper testing.
- `GET /api/reports/marked` → `[ { id, target, kind, source, severity, title, note } ]` (or `{marked:[...]}`).
- `PATCH /api/reports/mark/{id}` body `{ note }` → saves the notes/plan (called on textarea blur).
- `GET /api/reports/export?format=html|json|markdown` → downloadable report (opened in a new tab).

### Chat (central feature)
- `GET /api/chat/history` → `[ { role, content } ]` (or `{messages:[...]}`).
- `POST /api/chat` body `{ message, context:[{role,content}], stream: true }`.
  - Context messages come from the toggleable chips (scope / latest recon / marked findings), prefixed to the user message.
  - **Streaming**: respond `text/event-stream` with `data:` lines. Each `data:` may be a raw token or JSON `{token|delta|content}`. Terminate with `data: [DONE]`. Non-streaming JSON `{content}` also works as a fallback.
  - **Suggested actions**: if the assistant reply contains fenced blocks ```` ```action {json} ``` ````, the frontend renders clickable buttons. Recognized actions: `run_recon {target,sources?,brute?}`, `run_shodan {target}`, `run_scanner {scanner,target|url|params}`, `mark {target,kind,note}`, `load_scope`.

---

## Conventions
- **Severity colors**: critical/high/medium/low/info have dedicated classes (`.sev-*`).
- **Scope violations**: anything out of scope is styled red (`.oos` / `.scope-violation`).
- **Monospace** for hosts/IPs/ports/payloads/code.
- **Markdown**: a ~50-line inline parser in `app.js` (bold, italic, inline code, fenced code, links, lists, headings, paragraphs). No external library.
