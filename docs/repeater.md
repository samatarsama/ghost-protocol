# Repeater, Burp-Repeater-style HTTP inspection & replay

A focused panel for building an HTTP request by hand, sending it (scope-enforced),
inspecting the full response, and saving / replaying / tweaking / re-sending it.
Also imports & exports curl, pulls requests back out of the audit Traffic log,
and diffs two requests or two responses.

```
frontend/tabs/repeater.js          the tab (two-pane editor + response)
backend/routes/repeater.py         /api/repeater/*
backend/modules/repeater/
  __init__.py                      package surface + header-aware diff (diff_pair)
  store.py                         JSONL stores (requests, collections, sends)
  sender.py                        scope-checked async httpx sender
  curl_io.py                       curl import + export (no shelling out)
  tests.py                         unit tests
```

## Model

Stored under `reports/` (override the directory with `RECON_REPORTS_DIR`):

| file                          | shape                                                        | semantics             |
|-------------------------------|--------------------------------------------------------------|-----------------------|
| `repeater_requests.jsonl`     | saved requests (`req_<10hex>`)                               | last line per id wins |
| `repeater_collections.jsonl`  | `{id: col_<8hex>, name, description, created_at}`           | last line per id wins |
| `repeater_sends.jsonl`        | send results (`send_<10hex>`)                               | append-only, newest tail |

Request entry:

```json
{
  "id": "req_ff73736e3b", "collection_id": "col_ab156cf5 | null",
  "name": "GET / (local)", "method": "GET", "url": "http://127.0.0.1:8777/",
  "headers": [["Accept", "*/*"]], "body": null, "content_type": null,
  "created_at": "...", "updated_at": "...", "tags": ["api"], "notes": "",
  "last_send_id": "send_... | null"
}
```

Deletes append a `{"id":..., "deleted": true}` tombstone (never rewrite). A
deleted collection **orphans** its requests, they are left in place, never
deleted.

> Unlike the audit streams, the Repeater stores are **not redacted**: the whole
> point is to replay the exact bytes you typed, including your own `Authorization`
> headers. The files live alongside the other `reports/` artefacts.

### Example `send_result`

```json
{
  "id": "send_1a2b3c4d5e",
  "request_id": "req_ff73736e3b",
  "request_snapshot": {
    "collection_id": null, "name": "local root", "method": "GET",
    "url": "http://127.0.0.1:8777/", "headers": [], "body": null,
    "content_type": null, "tags": [], "notes": "", "last_send_id": null,
    "id": "req_ff73736e3b"
  },
  "response": {
    "status_code": 200, "elapsed_ms": 3,
    "headers": [["content-type", "text/html; charset=utf-8"], ["content-length", "786"]],
    "body_text": "<!DOCTYPE HTML ...>", "body_size": 786,
    "redirected_from": [], "content_type": "text/html; charset=utf-8"
  },
  "sent_at": "2026-12-07T12:00:00.000+00:00",
  "error": null,
  "scope_verdict": "in_scope"
}
```

An out-of-scope or failed send has `"response": null` and `"error"` set
(e.g. `"out_of_scope: Host 'example.com' is not in the authorized scope."`),
with `scope_verdict` one of `in_scope | bypass_on | out_of_scope`.

## Sender behaviour (`sender.send_request`)

1. Parses the URL → host + port + full URL and calls
   `scope.require_in_scope(get_current_scope(), host=, port=, url=)`.
2. Out of scope (and bypass off) → returns a `send_result` with `error` and
   `scope_verdict="out_of_scope"`, **without sending**. Never raises.
3. Bypass active → `scope_verdict="bypass_on"`.
4. Sends through `httpx.AsyncClient(follow_redirects, timeout, verify, trust_env=False)`.
   Header pairs preserve duplicates; `X-Recon-Scope-Verdict` is attached so the
   audit HTTP-hook records the same verdict (the hook strips it before the wire).
5. Body: JSON object body with a json content-type → `json=`; urlencoded →
   `data=`; otherwise raw bytes via `content=`.
6. Response body is captured and truncated at **1 MB** with a
   `<truncated: N more chars, M bytes total>` marker. `body_size` is the full size.
7. The result is persisted via `store.add_send` (which also points the parent
   request's `last_send_id` at it). Every send therefore lands in **both** the
   global audit Traffic log and this module's per-request send history -
   intentional dual recording.

## Routes (prefix `/api/repeater`)

| method + path | purpose |
|---|---|
| `POST /send` | send a request_dict (+ `save`, `save_name`); returns the send_result |
| `POST /send/{request_id}` | load a saved request, send it |
| `POST /requests` | save / upsert (by `id`) a request |
| `GET /requests?collection_id=&tag=&q=` | list saved requests |
| `GET /requests/{id}?sends=5` | request detail + its last few sends |
| `PATCH /requests/{id}` | update name/notes/tags/body/headers/url/method/… |
| `DELETE /requests/{id}` | tombstone delete |
| `GET /sends?request_id=&limit=50` | send history (newest first) |
| `GET /sends/{id}` | one send result |
| `POST /import_curl` | `{curl}` → request_dict (not saved) + `warnings` |
| `GET /export_curl?request_id=` · `POST /export_curl` (request_dict) | → `{curl}` |
| `POST /from_traffic` | `{traffic_id}` → request_dict materialised from an audit Traffic record |
| `POST /collections` · `GET /collections` · `DELETE /collections/{id}` | collections |
| `POST /diff` | `{a, b}` (ids or dicts) → side-by-side header + line-body diff |

`diff` resolves a `req_*` id to the saved request and a `send_*` id to that
send's response; it auto-detects whether it is diffing requests or responses.

## curl I/O

`curl_to_request` tokenises with a quote-aware scanner (handles `'...'`,
`"..."`, `$'...'`, `\` line-continuations) and walks the tokens with a flag
table, it never shells out. Supported: `-X/--request`, `-H/--header`,
`-d/--data[-ascii|-binary]`, `--data-raw`, `--data-urlencode`, `-F/--form`,
`-b/--cookie`, `-A/--user-agent`, `-e/--referer`, `-u/--user` (→ Basic auth),
plus content-free boolean flags (`-k`, `-L`, `-s`, …). `$VAR` / `${VAR}` tokens
are stripped to their bare name; unsupported flags are reported in `warnings`.
Method defaults to GET, or POST when a body flag is present without `-X`.
`request_to_curl` emits a one-line, safely single-quoted command.

## Frontend tab

Two panes matching Burp's Repeater:

* **Left, request editor**: collection + name header with a saved/unsaved
  badge, method dropdown, mono URL input, header table (add/remove), body with
  `raw / form / json / none` content-type tabs, a query-params table that syncs
  two-way with the URL, and buttons Send / Save / Import curl / Copy as curl /
  Variables / New / Delete. A live scope-verdict strip under the URL
  (green in-scope / amber bypass / red out-of-scope) via `POST /api/scope/check`.
  "Variables" inserts `{{host}}` / `{{base}}` tokens (from the current scope),
  substituted by simple string replace before send.
* **Right, response**: coloured status code, elapsed time, body size,
  content-type and verdict badge; tabs Pretty (JSON pretty-print / tiny HTML
  highlighter / plain) · Raw · Headers · Redirect chain; "Copy body" and
  "Diff with previous" (compares against the prior send for the same request).
* **Top bar**: collection switcher + "+ collection", a search box over saved
  requests, and a "History" button (last 50 sends across all requests).
* **Keyboard**: `Ctrl/Cmd+Enter` send · `Ctrl/Cmd+S` save · `Ctrl/Cmd+K`
  quick-switcher over saved requests.

Styling is injected by the module under a `.rep-*` CSS block that uses the
suite's theme variables (dark + light).

## Limits

* Response body captured up to **1 MB** (then truncated with a marker);
  `body_size` still reports the full byte count.
* `GET /sends` default `limit=50`, max 500; request-detail embeds the last 5
  sends by default.
* Send timeout defaults to 30 s (`timeout` on `POST /send`); `verify` and
  `follow_redirects` are also per-send.
* `-F/--form` is imported as urlencoded text (multipart boundaries are not
  reconstructed), flagged in `warnings`.

## Tests

```
cd backend && python3 -m unittest modules.repeater.tests -v    # 22 tests
```

Covers: store CRUD / upsert / filters / collection-orphaning / send-history
pointer; sender scope-refusal (returns a result, never raises), no-scope,
live GET/POST against a local `http.server`, bypass verdict; 10 curl import
samples + detail assertions + roundtrip; and header/body diff detection.
