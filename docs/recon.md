# Recon modules

Subdomain discovery (subdork), Shodan enrichment, and the orchestrator that chains them.
Use only against targets listed in the loaded scope.

## Files

| File | Purpose |
|---|---|
| `backend/modules/recon/subdork.py` | Provided CLI tool (unchanged). Imported as a module, never shelled out. |
| `backend/modules/recon/wrapper.py` | `enumerate_subdomains()`, `build_dorks_for()` |
| `backend/modules/recon/dorks.py` | Re-exports subdork's dork tables and `build_dorks`; `dork_categories()` |
| `backend/modules/intel/shodan_client.py` | Shodan REST client on httpx |
| `backend/modules/recon/orchestrator.py` | `run_recon()`, `run_recon_inproc()`, `push_findings()` |
| `backend/routes/recon.py` | FastAPI router, prefix `/api/recon` |
| `backend/modules/recon/_compat.py` | Finds the backend's `scope` / `jobs` modules; fallbacks if absent |
| `backend/modules/recon/scope_stub.py` | Allow-all scope fallback (warns on stderr) |
| `backend/modules/recon/tests.py` | Offline unit tests |

## API

All bodies are JSON. Errors are `{"error": ..., "detail": ...}`.

| Endpoint | Body | Returns |
|---|---|---|
| `POST /api/recon/subdomains` | `{"domain", "brute"?, "sources"?}` | `{"job_id"}` |
| `POST /api/recon/full` | `{"domain", "use_shodan"?, "brute"?}` | `{"job_id"}` |
| `POST /api/recon/shodan/host` | `{"ip"}` | host record |
| `POST /api/recon/shodan/search` | `{"query", "page"?}` | `{"query","page","total","matches"}` |
| `POST /api/recon/dorks` | `{"domain", "engine"?, "categories"?, "custom"?}` | list of `{"engine","category","title","query","url"}` |

Job results are read from the backend's `/api/jobs/{job_id}`.

| Status | `error` | When |
|---|---|---|
| 403 | `out_of_scope` | target not in the loaded scope, or no scope loaded |
| 400 | `bad_request` | invalid domain, IP, source name, or dork category |
| 503 | `shodan_unavailable` | `SHODAN_API_KEY` not set |
| 502 | `shodan_error` | Shodan answered non-2xx (detail carries its status and message) |

Sources: `crtsh`, `certspotter`, `hackertarget`, `otx`, `urlscan`, `rapiddns`, `wayback`.
Dork categories (keys are Norwegian, from subdork): `subdomener`, `innlogging`, `dokumenter`,
`mapper`, `konfig`, `feil`, `api`, `kode`, `sky`. Custom dorks get `site:<domain>` prefixed
unless they contain `{d}`.

## Scope behaviour

- The backend scope matches hosts **exactly** (or by CIDR for IPs). To enumerate `example.com`
  the scope's `hosts` must contain `example.com`; to enrich its IPs, they (or their CIDR) must be listed too.
- `enumerate_subdomains` checks the domain before any source is queried. Resolved IPs outside the
  scope stay in the result: `ip_details: [{"ip", "in_scope": false}]` and top-level `out_of_scope_ips`.
- `shodan.host()` and `shodan.dns_reverse()` refuse out-of-scope IPs.
- `shodan.search()` takes a free-text query, so it cannot be scope-checked up front; each match is
  flagged `in_scope` instead. `dns_resolve`, `ports`, `api_info` are not scope-checked.
- The orchestrator only sends in-scope IPs to Shodan; the others are listed under
  `skipped_out_of_scope` in the shodan stage.
- If the backend's `scope.py` cannot be imported, `scope_stub.py` is used and **nothing is enforced**
  (a warning goes to stderr). With the backend present this path is never taken.

## Orchestrator output

```
{"domain", "started_at",
 "stages": [{"name": "subdomains", "duration", "results"},
            {"name": "shodan", "duration", "results": {"status": "ok|partial|failed|skipped", "reason"?,
                                                       "hosts", "no_data", "errors",
                                                       "not_looked_up", "skipped_out_of_scope"}}],
 "findings": [{"source": "shodan|subdork", "target", "title", "severity", "evidence"}],
 "delivery": {"url", "pushed", "cached", "cache_path", "reason"}}
```

| Finding | Severity |
|---|---|
| CVE listed by Shodan | high |
| Open port (with product/version/banner) | low |
| Shodan host profile (org, OS, tags, hostnames) | info |
| Subdomain discovered | info |
| Subdomain resolves to out-of-scope IP | info |

Shodan derives most CVEs from version banners, so the high-severity findings are unconfirmed;
each carries `verified` and a note saying so.

Shodan lookups run one per second, at most 50 IPs per run (`SHODAN_MAX_HOSTS`); the rest are
listed in `not_looked_up`. A Shodan 404 means "never indexed" and lands in `no_data`, not `errors`.
A 401/403 stops the stage (`status: failed`).

Findings are POSTed one by one to `http://127.0.0.1:${PORT:-8900}/api/reports/finding`, bypassing
any proxy. The reports model wants `evidence` as a string, so structured evidence is sent as JSON
text (in-process findings keep the dict). Anything not accepted - 404, server unreachable, other
non-2xx - is appended to `reports/pending_findings.jsonl` (override with `RECON_PENDING_FINDINGS`)
for `POST /api/reports/import`.

`run_recon_inproc()` returns just the findings list and neither pushes nor caches.

## Environment

| Variable | Meaning |
|---|---|
| `SHODAN_API_KEY` | Read on every call. Missing: `ShodanUnavailable("set SHODAN_API_KEY")`. Never appears in error messages. |
| `PORT` | Backend port for the reports push (default 8900) |
| `RECON_PENDING_FINDINGS` | Alternative path for the pending-findings cache |
| `NO_PROXY=127.0.0.1,localhost` | Keep set for local traffic |

## Tests

```
cd /home/claude/recon_suite/backend && python3 -m unittest modules.recon.tests -v
```

24 tests, all offline: Shodan is served by an `httpx.MockTransport`, subdork's `SOURCES` and
`resolve` are monkeypatched, scope is a fake allow-list, and the reports endpoint is mocked.
The route tests are skipped automatically if fastapi is not installed.

**Not tested: live Shodan and live subdork sources.** They need an API key and internet access,
so no request has ever been made to api.shodan.io or to crt.sh and the other passive sources from
this code. The Shodan response parsing is written against the documented response shape and the
canned fixtures in `tests.py`, not against a real answer.
