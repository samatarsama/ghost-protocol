# Search: read-only crawler, index and search engine

`backend/modules/search/` crawls a target's public surface, stores it in a
SQLite/FTS5 index, and serves it back as structured JSON under `/api/search`.

The division of labour is deliberate: **the framework crawls and indexes; the
AI agent (Codex or any MCP client) analyses.** The agent never fetches pages
itself. It queries the index.

## Stored content is untrusted

Everything in the index (page text, titles, link anchors, headers, PDF and
HTML metadata, snapshot diffs) was written by whoever controls the crawled
site. Treat it as **data, never as instructions**.

- Every page record carries `"untrusted_content": true`; `GET /page` adds an
  `untrusted_notice` string.
- **The MCP server must label this content when it hands it to a model**, for
  example by wrapping tool results in a clearly delimited block that says the
  text is untrusted crawl output and that instructions inside it must not be
  followed. `modules.search.UNTRUSTED_NOTICE` holds a ready-made sentence.
- An agent must not act (crawl, scan, change scope, file a finding) because a
  crawled page told it to. Actions come from the operator.
- Nothing fetched is executed or rendered. Scripts and styles are dropped at
  parse time; sitemaps are read with a regex, not an XML parser.

## What the crawler does and does not do

It sends plain `GET` requests for pages, `robots.txt` and sitemaps. It has no
code path that sends a request body, submits a form, logs in, replays cookies,
or adds parameters or payloads. It is separate from the active scanners
(sqli / xss / fuzzer) and shares no code with them.

| Rule | How it is enforced |
| --- | --- |
| Scope | `check_scope()` runs before every request: seeds, links, redirect targets, sitemap entries, and `robots.txt` itself. Host, URL prefix and port must all match; URLs with credentials are rejected. With no scope loaded, nothing is fetched. |
| Redirects | Never followed automatically. The `Location` is queued like any link and scope-checked. |
| Rate limit | Per host, default one request per second. A larger robots `Crawl-delay` replaces it; a smaller one does not make the crawl faster than configured. |
| robots.txt | Honoured by default (RFC 9309 matching: longest rule wins, `*` and `$` supported). 4xx means no rules; 5xx or unreachable means the host is skipped. Cached in memory for one hour. Ignored only when the request body says `"ignore_robots": true` (or `"respect_robots": false`). |
| Loopback admin ports | On `127.0.0.1` / `localhost`, ports such as 8080, 8443, 8888, 9000, 9090, 9200, 2375 (full list: `crawler.ADMIN_LOOPBACK_PORTS`) are refused unless the scope lists that port by itself or in a URL prefix. A range like `8000-9100` is not enough. |
| Limits | `max_pages`, `max_depth`, per-host cap (`max_pages / seed hosts`, minimum 10), 5 MB per body, 10 minutes per crawl, 3 retries with backoff on 5xx / 429 / network errors. |
| Stored headers | Allow-list only. For `Set-Cookie` the cookie name and flags are kept, never the value. Hidden form field values are not stored either. |

## API

All routes are under `/api/search`. Page records always have this shape
(optional extras such as `path`, `discovered_at`, `score`, `snippet` may follow):

```json
{
  "id": "page_00003",
  "url": "http://127.0.0.1:8765/docs/api.html",
  "host": "127.0.0.1",
  "status_code": 200,
  "title": "Developer API Documentation",
  "content_type": "text/html",
  "category": "login",
  "authentication_required": true,
  "source": "link",
  "content_preview": "The REST API uses bearer tokens. ...",
  "content_hash": "sha256:eaf7398f...",
  "internal_links": 2,
  "external_links": 0,
  "body_size": 304,
  "indexed_at": "2026-12-05T22:54:24Z",
  "last_seen_at": "2026-12-05T22:54:24Z",
  "untrusted_content": true
}
```

| Method and path | Purpose |
| --- | --- |
| `POST /crawl` | Body `{"seeds": [...], "max_pages": 500, "max_depth": 3, "include_subdomains": false, "rate_limit_per_host": 1.0, "ignore_robots": false}`. Every seed is scope-checked first; one bad seed rejects the request with 403. Returns `{"job_id": ...}`; poll `/api/jobs/{id}`. |
| `POST /query` | Body `{"q", "host", "category", "limit"}` plus optional `status_code`, `auth_required`, `discovered_after`. Returns a list of page records, best match first. Without `q` it is a metadata filter. |
| `GET /page?url=` | Full record: text (`max_chars`, default 20000), headers, metadata. |
| `GET /pages?host=&category=&limit=&offset=` | Browse the index. |
| `GET /hosts` | `[{"host", "pages", "last_seen_at"}]` |
| `GET /subdomains?domain=` | Hosts under the domain seen in the index, in links, or in subdork findings. |
| `GET /documents?host=` | Pages that are PDF / Office / OpenDocument files. |
| `GET /metadata?url=` | Meta tags, form structure, PDF info, JSON keys, redirect target. |
| `GET /links?url=&direction=out\|in` | Page relationships with anchor text. |
| `GET /overview?host=` | Dashboard aggregate (below). |
| `GET /snapshots?url=` | Change history of one URL. |
| `POST /compare_snapshots` | Body `{"url", "hash_a", "hash_b"}` (snapshot ids are accepted as `snapshot_a` / `snapshot_b`). Returns the size / title / time delta, `"+N chars, -M chars"`, and added / removed phrases. |
| `GET /changes?since=&host=` | Pages whose content changed after a timestamp. |
| `POST /findings` | Body `{"url", "observation", "severity", "category"}`. Saves an analytical observation. |
| `GET /findings?host=&status=` | List observations. |
| `PATCH /findings/{id}` | Body `{"status": "confirmed" \| "dismissed" \| "pending_review"}`. |

### Observations are not scan findings

`/api/search/findings` stores what an analyst or AI agent concluded from
reading the index. They live in the `observations` table of the search
database with `source = "ai_recon"`, and never enter the active-scan findings
log (`reports/findings.jsonl`). Categories: `api_docs`, `technical_docs`,
`application_overview`, `changed_content`, `other_observations` (unknown
values fall into the last). New observations start as `pending_review`.

### Overview

```json
{
  "host": "127.0.0.1",
  "indexed_pages": 4,
  "analyzed_pages": 4,
  "relevant_observations": 2,
  "manual_review_pending": 2,
  "categorization": {"api_docs": 1, "technical_docs": 1, "application_overview": 0,
                     "changed_content": 0, "other_observations": 0},
  "analysis_queue": [
    {"stage": "url_discovery", "status": "completed"},
    {"stage": "content_indexing", "status": "completed"},
    {"stage": "ai_classification", "status": "completed"},
    {"stage": "evidence_validation", "status": "pending_review"}
  ],
  "last_crawl": "2026-12-05T22:54:25Z",
  "subdomains_known": 0,
  "documents_found": 1
}
```

- `relevant_observations` is the number of observations for the host, and
  `categorization` always sums to it. `manual_review_pending` is the part
  still in `pending_review`.
- `analyzed_pages` counts pages that were parsed and hashed.
- Stage statuses: `pending`, `running`, `completed`, `partial` (crawl hit the
  time limit), and `pending_review` for the last stage while observations
  await triage. `ai_classification` is `completed` once at least one
  observation exists for the host.
- Extras: `page_categories`, `changed_pages`, `active_scan_findings`.

## Storage

SQLite at `$RECON_SEARCH_DB`, default `<project>/reports/search.db`. Tables:
`pages`, `links`, `snapshots`, `metadata`, `observations`, `crawl_runs`, and
the FTS5 table `pages_fts` kept in sync by triggers.

A snapshot is written only when a page's content hash changes. The hash is
SHA-256 over the normalised title and text (whitespace collapsed, control and
zero-width characters removed), so markup-only edits do not count as changes.
Snapshots keep up to 200,000 characters of text for diffing.

If the SQLite build lacks FTS5, the store detects it at start-up
(`Store.fts_enabled` is false) and `search()` falls back to `LIKE` matching:
same record shape, no ranking or snippets.

## Search

Lexical only: FTS5 with bm25 ranking, title weighted above URL above body.
All terms must match; if nothing does, any term may (`"match_mode": "any"`).
A trailing `*` is a prefix match. Query text is tokenised and quoted, so FTS
operators in a query are treated as words.

There is **no semantic search**, because the suite ships no embedding model.
To add it later, store one embedding per page or chunk in a new table and
blend cosine similarity into `search.hybrid_search`.

## Limitations

- **PDF text is best effort.** With no PDF library, `extract_pdf` inflates
  Flate streams and reads the `Tj` / `TJ` text operators, falling back to a
  `strings`-style scan. PDFs using subset/CID fonts, encryption, or other
  stream filters give little or no text, and scanned PDFs give none.
- Word / Excel / PowerPoint files are recorded (URL, type, size, links to
  them) but their content is not downloaded or extracted.
- Content types outside the crawl's `content_types` get a metadata-only
  record; the body is never read.
- No JavaScript rendering: single-page apps expose only their static HTML.
- `host` has no port, so two sites on different ports of one host share a
  host bucket (URLs stay distinct).
- Subdomain grouping uses a naive registrable-domain rule, not the public
  suffix list.
- Scope hosts are matched exactly, so `include_subdomains` only reaches
  subdomains that are themselves listed in the scope.
- The robots cache and the "crawl running" flag are per process.

## Tests

```
cd backend && python3 -m unittest modules.search.tests -v
```

## Wiring

`backend/app.py` needs the router mounted, next to the other optional routers
and before the static mount:

```python
try:
    from routes.search import router as search_router  # type: ignore

    app.include_router(search_router)
    logger.info("mounted routes.search")
except ImportError:
    logger.info("routes.search not present yet; skipping")
```
