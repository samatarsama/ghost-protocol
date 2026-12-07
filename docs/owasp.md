# Recon Suite, OWASP Top 10 Hunter

An integrated checker that probes a single in-scope target for findings across
every OWASP **Top 10 (2021)** category (A01–A10) and pushes normalized findings
into the reports subsystem.

Like every other network-touching module, it refuses to act outside the loaded
scope: `run_owasp_scan` calls `scope.require_in_scope(..., url=...)` before any
request, and the route returns `403 out_of_scope` on a violation.

## Layout

```
backend/
  modules/owasp/
    __init__.py        re-exports checks + orchestrator
    checks.py          one async check per category + helpers (finding builder,
                       stdlib MurmurHash3 for favicon hashes, scanner subprocess)
    orchestrator.py    run_owasp_scan(): scope gate, shared client, aggregate, push
    tests.py           unit tests (FakeSession, scope-refusal, submission mapping)
  routes/owasp.py      APIRouter(prefix="/api/owasp"): POST /scan, GET /categories
frontend/tabs/owasp.js ES module tab (form + category checkboxes + results)
```

## Checks

Each check is `async def check_aXX(url, session) -> list[dict]` returning
findings shaped as:

```json
{"source":"owasp","target":"<url>","title":"...","severity":"info|low|medium|high|critical",
 "category":"A01..A10","evidence":"...","cwe":"CWE-...","remediation":"..."}
```

| Cat | What it probes |
|-----|----------------|
| A01 | CORS reflects `Origin` + credentials; path-traversal (`/etc/passwd`); exposed `.git/HEAD`, `.env`, `.svn/entries`, `.DS_Store`, `/admin`; dangerous HTTP methods via `OPTIONS` |
| A02 | HTTP served without HTTPS redirect; TLS cert (expired / self-signed / SHA-1 / <2048-bit RSA, parsed with `cryptography`); missing or short HSTS; auth cookies missing `Secure`/`HttpOnly`/`SameSite` |
| A03 | Shells out to the existing `sqli_scanner.py` and `xss_scanner.py` (only when the URL has query params) with `--scope <tmp> --yes --i-have-permission`, normalizing their findings; plus an `X-Forwarded-Host` header-injection reflection probe |
| A04 | Rate-limiting probe on `/login`, `/register`, `/forgot-password` (20 reqs < 5s, looks for 429/CAPTCHA) when the path exists; reachable common admin interfaces |
| A05 | Missing `Content-Security-Policy`/`X-Frame-Options`/`X-Content-Type-Options`/`Referrer-Policy`/`Permissions-Policy`; version banner disclosure; directory listing (`Index of /`); default pages (`phpinfo.php`, `server-status`, …); verbose SQL/stack error signatures |
| A06 | `Server`/`X-Powered-By`/`X-AspNet-Version`/`X-Generator`, `<meta generator>`, framework asset paths (`/wp-content/`, Drupal, Next.js…), and a favicon MurmurHash3 fingerprint. Best-effort hook: POSTs each component to `/api/versions/lookup` if Agent 2's module is mounted (failures ignored) |
| A07 | Login-form detection; absent `minlength`/`pattern` password-policy hints; session identifier issued before authentication (fixation risk) |
| A08 | External `<script src>` / `<link rel=stylesheet>` from another origin without an `integrity=` (SRI) attribute |
| A09 | One advisory info finding (external testing can't verify logging). **Toggleable** via `a09_note` so it doesn't spam reports |
| A10 | SSRF: injects `http://169.254.169.254/latest/meta-data/` and `http://127.0.0.1:22` into URL-like params (`url`, `redirect`, `target`, `callback`, …) and flags AWS-metadata / `SSH-` indicators |

## Orchestrator

```python
run_owasp_scan(url, *, categories=None, timeout=30, a09_note=True, push=True) -> dict
```

Validates scope, opens one shared `httpx.AsyncClient(follow_redirects=True,
timeout=timeout, http2=False, verify=True)`, runs each requested check wrapped
in try/except (a failing check is recorded in its stage, never aborts the run),
aggregates, and pushes. Returns:

```json
{"url":..., "categories":[...], "findings":[...], "finding_count":N,
 "stages":[{"category":"A01","title":...,"duration":0.12,"findings_count":4}, ...],
 "pushed":N, "cached":0}
```

## API

- `POST /api/owasp/scan`, body `{"url": str, "categories"?: ["A01",...],
  "timeout"?: 30, "a09_note"?: true}` → submits via `jobs.submit_job` and
  returns `{"job_id": ...}`. Poll `GET /api/jobs/{id}`; the job `result` is the
  orchestrator dict above.
- `GET /api/owasp/categories`, `{"categories":[{"id":"A01","title":...}, ...]}`
  (the frontend renders the checkboxes from this, with a static fallback).

## Reports push mapping (important)

The reports module's `FindingSubmission.source` is a `Literal` that does **not**
include `"owasp"`, and it is owned by another component (not editable here). So:

- Findings keep `source="owasp"` (plus `category`, `cwe`, `remediation`)
  internally and in the job result returned to the frontend.
- On push to `POST /api/reports/finding` they are converted to a valid Source:
  A03 SQL-injection findings → `sqli`, A03 XSS findings → `xss`, **everything
  else → `fuzzer`**. The OWASP category is preserved as a `[A0X]` title prefix
  and the CWE + remediation are folded into the pushed `evidence`, so nothing is
  lost. Push uses a `trust_env=False` httpx client with a
  `reports/pending_findings.jsonl` fallback, mirroring `routes/scanners.py`.
- The frontend "Export report (HTML)" button links to
  `/api/reports/export?format=html`. The export route does **not** support a
  `source` query filter, so per-scan source filtering is intentionally skipped
  (as the brief allowed).

## Verification

```bash
cd backend
python3 -m py_compile modules/owasp/*.py routes/owasp.py        # all clean
python3 -m unittest modules.owasp.tests -v                       # 13 tests, OK
```

End-to-end (against a tiny local vuln server) produced **40 findings across 8
categories**, all pushed to reports, with out-of-scope URLs refused `403`.

> Note: full-app boot was verified with a harness that mounts only the routers
> this feature needs. At the time of writing, `backend/routes/dorks.py` (another
> agent's file, wired into `app.py`) raises a `FastAPIError` at import
> (`response field` annotated `JSONResponse | dict` without `response_model=None`),
> which crashes `app:app` boot, unrelated to this module. Once that is fixed the
> OWASP router mounts normally (see below).

## ⚠️ Integration the coordinator must do

### 1. Backend router mount (`backend/app.py`)

`app.py` does **not** yet import `routes.owasp`. Per instructions I did not edit
it. Add one defensive block alongside the other optional routers:

```python
try:
    from routes.owasp import router as owasp_router  # type: ignore

    app.include_router(owasp_router)
    logger.info("mounted routes.owasp")
except ImportError:
    logger.info("routes.owasp not present yet; skipping")
```

### 2. Frontend nav entry

Add to the nav/route table in `frontend/index.html` / `frontend/app.js`:

```js
{ label: "OWASP", hash: "#owasp", module: "/tabs/owasp.js" }
```

The tab's exported entry point is `renderOwasp(view)` (named export in
`/tabs/owasp.js`), matching the `render<Name>` convention of the other tabs.

## Dependencies

Uses only what the suite already ships: `httpx`, `cryptography` (A02 cert
parsing), and the stdlib (`ssl`, `socket`, `asyncio`). MurmurHash3 is
implemented in pure Python in `checks.murmur3_x86_32` (mmh3-compatible signed
output) since `mmh3` is not installed; SHA-256 of the favicon is also reported.
