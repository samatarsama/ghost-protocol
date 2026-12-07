# Recon Suite, Search + AI Recon frontend tabs

Two tabs over the crawled index (`/api/search/*`). Vanilla ES modules, no build, no dependencies.
Each module injects its own `<style>` block once (`.sr-*` / `.air-*` classes), so `style.css` is untouched.

| File | Export | Purpose |
|---|---|---|
| `frontend/tabs/search.js` | `renderSearch(view)` | Search engine UI over the index, crawl launcher, page detail drawer |
| `frontend/tabs/ai_recon.js` | `renderAiRecon(view)` | Analytics dashboard (Norwegian labels, per the mock) |

Both return a cleanup function, which the router already calls on tab switch.

## Wiring (coordinator, three edits, none done by this agent)

Nav entries:

```js
{ label: "Search",   hash: "#search",   module: "/tabs/search.js"   }   // export renderSearch
{ label: "AI Recon", hash: "#ai_recon", module: "/tabs/ai_recon.js" }   // export renderAiRecon
```

`frontend/app.js`:

```js
import { renderSearch }  from "/tabs/search.js";
import { renderAiRecon } from "/tabs/ai_recon.js";
// in ROUTES:
  search:   renderSearch,
  ai_recon: renderAiRecon,
```

`frontend/index.html`, inside `#nav-list`:

```html
<li><a href="#search" data-tab="search"><span class="ico">&#8981;</span><span class="lbl">Search</span></a></li>
<li><a href="#ai_recon" data-tab="ai_recon"><span class="ico">&#9672;</span><span class="lbl">AI Recon</span></a></li>
```

The AI Recon empty-index note tells the user to start a crawl from "Search-fanen", so keep the label `Search`.

## Behaviour

**Search**, query box, host dropdown, single-select category chips (click again to clear), collapsible
"Start crawl" panel (opens by itself when the index has 0 hosts), result rows, and a right-hand drawer with:
observations (existing + "Save observation" form), links in/out, snapshot history with Compare, metadata, full record.
`Esc` closes the drawer. A search needs a query *or* a host/category filter (empty `q` + filter = browse).

**AI Recon**, host selector, `Eksempeldata | Live` toggle, refresh button, four stat tiles, horizontal bar
chart (largest value = 100 % width, value to the right), analysis queue. Refreshes every 30 s while
`document.hidden` is false and when the browser tab becomes visible again; the timer and listener are removed on tab switch.
Sample numbers are shown, with a one-line note, when: the toggle is on Eksempeldata, the index has no hosts,
or a search endpoint fails.

**Module missing**, a 404 or network error on any `/api/search/*` call renders "Search module not loaded yet"
(notice or toast); nothing throws out of the tab.

**Untrusted content**, every crawled string is inserted as text, never HTML, and only `http:`/`https:` URLs
become links.

## API expectations

Contract endpoints, as used:

| Call | Sent | Read from the response |
|---|---|---|
| `GET /api/search/hosts` |, | `[{host, pages}]`, `{hosts:[...]}`, `["host"]` or `{"host": n}`; count key may be `pages`/`count`/`page_count`/`indexed_pages` |
| `POST /api/search/query` | `{q, limit: 50, host?, category?}` | `[page]` or `{results:[page], total}` (also `pages`/`items`/`hits`) |
| `GET /api/search/page?url=` |, | page record, or `{page: {...}}` |
| `GET /api/search/metadata?url=` |, | flat object, or `{metadata: {...}}`; rendered as key/value table |
| `GET /api/search/links?url=&direction=out\|in` |, | `["url"]` or `{links:[{url, text}], total}` |
| `GET /api/search/snapshots?url=` |, | `[snap]` or `{snapshots:[snap]}` |
| `POST /api/search/compare_snapshots` | `{url, snapshot_a, snapshot_b}` | any object; see below |
| `POST /api/search/crawl` | `{seeds:[...], max_pages, max_depth, respect_robots, include_subdomains}` | `{job_id}` or an inline result |
| `GET /api/search/findings?host=` |, | `[finding]` or `{findings:[finding]}` |
| `POST /api/search/findings` | `{url, host, page_id, observation, severity, category}` | any 2xx |
| `GET /api/search/overview?host=` |, | the overview shape |

`host` and `category` are omitted from the query body when unset (not sent as empty strings).

### Assumptions beyond the stated contract, please confirm with the search-backend agent

1. **Crawl job polling** uses the existing `GET /api/jobs/{id}` with the usual statuses
   (`queued|running|done|error` + synonyms). Optional progress fields shown if present: `progress`,
   `pages_indexed` (top level or in `result`). On completion `result.pages_indexed` is shown.
2. **Crawl body**: `seeds` is sent as an **array** (the comma-separated input is split client-side).
   A 4xx with `{detail: "..."}` (e.g. out of scope) is shown inline as "crawl rejected: ...".
3. **Snapshot objects**: `{id, captured_at, content_hash, status_code, body_size}`. The identifier sent to
   compare is `id` (fallbacks: `snapshot_id`, `captured_at`).
4. **Compare body**: `{url, snapshot_a, snapshot_b}`, older-listed snapshot first.
   Response is rendered generically: `changed` (bool) becomes a pill, `summary` (string) a line, other scalars
   a key/value table, arrays/objects (e.g. `added`, `removed`) scrollable blocks. A `{diff: {...}}` wrapper is unwrapped.
5. **Findings POST body**: `observation` (text), `severity` ∈ `critical|high|medium|low|info`, and
   `category` ∈ `api_docs|technical_docs|application_overview|changed_content|other_observations`, the same keys
   as `overview.categorization`, so saved observations can feed the dashboard counts. `page_id` is the record `id`.
6. **Findings GET items**: `{url, observation, severity, category, created_at}`; the drawer shows those whose
   `url` matches the open page.
7. **Links**: optional `total` on the response is used for the count; otherwise the list length.
   The "Links out" count shows `internal_links + external_links` from the page record until the list arrives.
8. **Query**: optional `total` drives "showing 50 of N". Empty `q` with a `host` or `category` is sent as a browse request.
9. **Overview**: extra `categorization` keys are rendered after the five known ones with a humanized label.
   Queue statuses: `completed`, `pending_review`, `in_progress`, `failed` (synonyms such as `done`, `running`,
   `error` are mapped; anything else is shown as plain text with a neutral bullet).

Endpoints in the contract that these tabs do not call: `/api/search/subdomains`, `/api/search/documents`.

## Verification

- `node --check` passes on both files.
- No browser or JSDOM was available without installing packages, so the modules were run under Node 22 against
  the **real** `frontend/app.js` with a small hand-written fake DOM and an inline mock HTTP server (throwaway
  script, not shipped). It also served `frontend/` statically and confirmed both modules load as `application/javascript`.
- Covered: live / sample / empty-index / module-missing states of AI Recon, bar widths, number grouping, status
  icons, cleanup; Search empty and missing states, query body, result rendering, HTML escaping, `javascript:` link
  blocking, drawer sections, snapshot compare, observation save, crawl start + job polling, cleanup.
- **Not covered:** real layout. The CSS has not been rendered in a browser, check the drawer, bar chart and
  the mobile breakpoint visually once the tabs are wired.
