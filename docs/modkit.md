# modkit, detection-oriented module framework

A Metasploit-style `use <module>` / `set` / `run` workflow for the recon suite -
**but strictly for safe detection and configuration auditing.** There are no
real exploits, payloads, or post-exploitation here.

> ## This is the detection layer only
> **For weaponization, use Metasploit in your own terminal, outside this suite.**
> Every modkit module does exactly one of:
> - gather information passively from headers / banners,
> - verify a known CVE is *present* by response fingerprint (never by sending a
>   working exploit),
> - audit a misconfiguration (missing headers, weak cookie flags, CORS), or
> - produce a safe proof-of-concept that demonstrates risk without exploitation
>   (e.g. show `/admin` returns 200 without auth, never bypass the auth).

### The hard scope boundary

`backend/modules/modkit/base.py` defines:

```python
ALLOWED_KINDS   = {"auxiliary", "discovery", "vuln_check", "config_audit", "poc"}
FORBIDDEN_KINDS = {"exploit", "payload", "post_exploitation",
                   "credential_bruteforce", "weaponized"}
```

The **registry refuses** to register any module whose `kind` is in
`FORBIDDEN_KINDS`, and the **runner refuses** to run one. If someone drops a
forbidden-kind module file into `catalog/`, `discover_from_folder` logs a loud
`REFUSED …` warning on the `recon_suite.modkit` logger and skips it, discovery
never aborts for one bad file. A module missing `META` is likewise skipped with
a warning.

---

## Architecture

```
backend/modules/modkit/
  __init__.py      public surface; discovers the catalog on import
  base.py          Module, Option, ModuleMeta, ModuleResult, ModuleContext, validate_meta
  registry.py      register / discover_from_folder / list_modules / get_module (allowlist gate)
  runner.py        run_module / run_module_batch, options, scope, hooked client, reports push
  catalog/         14 built-in modules, one file each (50–150 lines)
  tests.py         unit tests (20)
backend/routes/modkit.py    /api/modkit/*
frontend/tabs/modules.js    module browser + runner UI (.mk-* CSS)
```

### `ModuleContext`
Passed to every module's `async def run(self, ctx)`:

| field | meaning |
|-------|---------|
| `options` | resolved + validated option dict (keys are `Option` names) |
| `http` | an `httpx.AsyncClient` **pre-hooked by the audit module**, every request is auto-recorded to the Traffic log with `source="modkit"` |
| `logger` | stdlib logger |
| `scope` | current `Scope` (or `None`) |
| `reports_push` | async callable to push one normalized finding dict |

### Runner flow (`run_module`)
1. Look up the module via the registry; error if missing or forbidden-kind.
2. Validate options, required present, types coerced, `choices` honoured.
3. Derive `host` / `port` / `url` from options and call `scope.require_in_scope(...)`.
   An out-of-scope target returns `status="error"` with an `out_of_scope:` summary
   **before** the module is invoked.
4. Build a hooked `httpx` client (15 s default timeout).
5. `await module.run(ctx)`, wrapped in try/except → `status="error"` on exception.
6. If `push_to_reports` and the result is `vulnerable` (or `ok` with findings),
   POST each finding to `/api/reports/finding` with `source="modkit"`.
7. Return a structured envelope and append it to `reports/modkit_runs.jsonl`.

`run_module_batch(module_ids, options)` runs several modules sharing one option
set against the same target, the "quick audit" pattern.

### Example `ModuleResult` envelope

```json
{
  "id": "mkr_9b9fdfe22b2a",
  "module_id": "vuln_check/cors_misconfig",
  "kind": "vuln_check",
  "severity": "medium",
  "options": { "URL": "http://127.0.0.1:8080/" },
  "result": {
    "status": "vulnerable",
    "summary": "Reflects arbitrary Origin with Allow-Credentials: true",
    "evidence": {
      "sent_origin": "https://evil.recon-check.local",
      "access_control_allow_origin": "https://evil.recon-check.local",
      "access_control_allow_credentials": "true",
      "reflected": true, "wildcard": false, "status_code": 200
    },
    "findings": [{
      "source": "modkit",
      "target": "http://127.0.0.1:8080/",
      "title": "CORS: arbitrary Origin reflected with credentials",
      "severity": "high",
      "evidence": "ACAO=https://evil.recon-check.local ACAC=true"
    }],
    "raw": null,
    "duration_ms": 10
  },
  "pushed_findings": 1,
  "at": "2026-12-07T13:59:00Z"
}
```

---

## Built-in catalog (14 modules)

| id | kind | severity | references |
|----|------|----------|------------|
| `auxiliary/http_fingerprint` | auxiliary | info | OWASP-WSTG-INFO-02 |
| `auxiliary/http_methods` | auxiliary | low | CWE-650, OWASP-WSTG-CONF-06 |
| `auxiliary/robots_sitemap` | auxiliary | info | OWASP-WSTG-INFO-03 |
| `discovery/tls_info` | discovery | info | RFC-5280 |
| `discovery/tech_stack` | discovery | info | OWASP-WSTG-INFO-08 |
| `vuln_check/cors_misconfig` | vuln_check | medium | CWE-346, OWASP-WSTG-CLNT-07 |
| `vuln_check/clickjacking` | vuln_check | medium | CWE-1021, OWASP-WSTG-CLNT-09 |
| `vuln_check/host_header_injection` | vuln_check | medium | CWE-644, OWASP-WSTG-INPV-17 |
| `vuln_check/cve_2017_5638_struts` | vuln_check | high | CVE-2017-5638, CWE-20 |
| `config_audit/security_headers` | config_audit | medium | OWASP Secure Headers Project |
| `config_audit/cookie_flags` | config_audit | medium | CWE-614, CWE-1004, CWE-1275 |
| `poc/open_redirect` | poc | medium | CWE-601, OWASP-WSTG-CLNT-04 |
| `poc/ssrf_cloud_metadata` | poc | high | CWE-918, OWASP-WSTG-INPV-19 |
| `poc/subdomain_takeover` | poc | high | CWE-350, EdOverflow can-i-take-over-xyz |

Notable non-destructive designs:

- **`cve_2017_5638_struts`** is a *presence check only*. It sends a benign OGNL
  *syntax marker* (`%{(#test='test')}`) that performs no action, then looks for
  Struts error signatures. If the target shows a Struts fingerprint **but
  rejects the input with HTTP 400**, the result is `not_vulnerable` (the parser
  is correctly rejecting bad input). No working OGNL payload is ever sent.
- **`open_redirect`** uses the canary `https://recon-canary.invalid/` (the
  `.invalid` TLD never resolves, RFC 6761) and flags **only** when `Location`
  redirects to the canary's exact host, a partial/reflected-but-not-honoured
  value is not a false positive.
- **`ssrf_cloud_metadata`** probes with cloud metadata URLs but only flags when
  the *response body* contains metadata indicators; it never exfiltrates data.

---

## HTTP API (`/api/modkit`)

| method | path | body / query | returns |
|--------|------|--------------|---------|
| GET | `/api/modkit/modules?kind=&q=` |, | META list of registered modules |
| GET | `/api/modkit/modules/{module_id}` |, | one module's detail + options schema |
| POST | `/api/modkit/run` | `{"module_id","options",...}` | result envelope |
| POST | `/api/modkit/batch_run` | `{"module_ids":[...],"options":{...}}` | list of envelopes |
| GET | `/api/modkit/runs?module_id=&limit=` |, | run history (newest first) |
| GET | `/api/modkit/runs/{id}` |, | one run envelope |

Runs persist to `reports/modkit_runs.jsonl`.

---

## Frontend tab

`frontend/tabs/modules.js` ("Modules" in the **Recon & Attack** nav section,
after OWASP) renders:

- **Left**, module tree grouped by kind, searchable, with count badges.
- **Center**, selected module: name, severity badge, clickable CVE/CWE/OWASP
  references, and an options form rendered per `Option.kind` (text / number /
  toggle / dropdown / textarea). A **Run** button.
- **Right**, result panel (status pill, summary, pretty-printed evidence JSON,
  *Push to Reports* / *Run again* / *Open in Repeater* actions) plus a
  **Run history** drawer (last 50 runs).
- **Top bar**, *Quick audit*: a picker with checkboxes for every `config_audit`
  + `vuln_check` module and one URL field; runs a batch and shows an aggregated
  result table.

*Open in Repeater* writes the module's probe URL to `sessionStorage` under
`repeater.prefill` and navigates to `#repeater`, a no-op harm-free hand-off if
the Repeater tab (built by a parallel agent) is present.

---

## MCP tools (documented, not wired)

The coordinator can paste these into `backend/mcp_tools.py` in a follow-up. They
map 1:1 onto the HTTP routes above.

```python
SEARCH_TOOLS = [
    {
        "name": "modkit_list",
        "description": "List detection modules in the modkit catalog. "
                       "Optional filters: kind (auxiliary|discovery|vuln_check|"
                       "config_audit|poc) and q (substring over id/name/refs).",
        "input_schema": {
            "type": "object",
            "properties": {
                "kind": {"type": "string"},
                "q": {"type": "string"},
            },
        },
        "handler": "GET /api/modkit/modules",
    },
    {
        "name": "modkit_get",
        "description": "Get one module's metadata and options schema by id, "
                       "e.g. 'vuln_check/cors_misconfig'.",
        "input_schema": {
            "type": "object",
            "properties": {"module_id": {"type": "string"}},
            "required": ["module_id"],
        },
        "handler": "GET /api/modkit/modules/{module_id}",
    },
    {
        "name": "modkit_run",
        "description": "Run one detection module against an in-scope target. "
                       "Detection only, forbidden-kind modules cannot exist here.",
        "input_schema": {
            "type": "object",
            "properties": {
                "module_id": {"type": "string"},
                "options": {"type": "object"},
                "push_to_reports": {"type": "boolean", "default": True},
            },
            "required": ["module_id", "options"],
        },
        "handler": "POST /api/modkit/run",
    },
    {
        "name": "modkit_batch_run",
        "description": "Run several modules sharing one option set against the "
                       "same target (quick audit).",
        "input_schema": {
            "type": "object",
            "properties": {
                "module_ids": {"type": "array", "items": {"type": "string"}},
                "options": {"type": "object"},
            },
            "required": ["module_ids", "options"],
        },
        "handler": "POST /api/modkit/batch_run",
    },
    {
        "name": "modkit_runs",
        "description": "Fetch modkit run history, newest first.",
        "input_schema": {
            "type": "object",
            "properties": {
                "module_id": {"type": "string"},
                "limit": {"type": "integer", "default": 50},
            },
        },
        "handler": "GET /api/modkit/runs",
    },
]
```

---

## Edits made outside modkit's own files

These are the standard additive edits (same pattern as OWASP / versions):

1. **`backend/app.py`**, added the defensive mount block before the static
   mount:
   ```python
   try:
       from routes.modkit import router as modkit_router
       app.include_router(modkit_router)
       logger.info("mounted routes.modkit")
   except ImportError:
       logger.info("routes.modkit not present yet; skipping")
   ```
2. **`backend/modules/reports/models.py`**, one entry added to the `Source`
   literal: `..., "ai_recon", "modkit"]`.
3. **`backend/routes/reports.py`**, one entry added to `_VALID_SOURCES`:
   `..., "ai_recon", "modkit"}`.
4. **`frontend/app.js`**, `import { renderModules } from "/tabs/modules.js"`
   and `modules: renderModules` in `ROUTES`.
5. **`frontend/index.html`**, a new `<li>` ("Modules") in the "Recon & Attack"
   section, after OWASP.

---

## Testing

```bash
cd backend && python3 -m unittest modules.modkit.tests -v   # 20 tests
```

Covered: registry refuses every forbidden kind (+ a loud log on a dropped-in
forbidden file), catalog instantiation + META validation, `http_fingerprint`
product parse, `cors_misconfig` reflected-origin+credentials detection,
`open_redirect` exact-canary only (no partial-match false positive),
`security_headers` exact missing set, Struts presence-check decision rule
(400 → not_vulnerable, 5xx → vulnerable), option validation (missing required,
choices mismatch, int coercion, bad URL), and runner scope refusal before the
module is invoked. HTTP modules are driven through `httpx.MockTransport`.

`install nothing`, the framework reuses the audit module's auto-hooked `httpx`
clients, so all module traffic is recorded to the Traffic log automatically.
