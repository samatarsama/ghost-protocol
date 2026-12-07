# Dorks, curated Google/Bing dork catalog

A large, curated catalog of Google/Bing "dorks" (search-engine recon queries)
with a dedicated **Dorks** tab in the frontend. The catalog only *builds*
query strings and search-engine URLs, nothing is ever fetched by the suite.
The actual search runs in the operator's own browser when they click a link.

> Only use dorks against targets you own or have written authorization to test.

## Files (owned by this module)

| File | Purpose |
|------|---------|
| `backend/modules/recon/dork_catalog.py` | Master catalog (229 dorks) + builders/search helpers |
| `backend/routes/dorks.py` | API routes under `/api/dorks/*` |
| `backend/modules/recon/tests_dorks.py` | Offline unit tests |
| `frontend/tabs/dorks.js` | Dedicated Dorks UI tab |

The existing `backend/modules/recon/dorks.py` / `subdork.py` and the
`/api/recon/dorks` endpoint are **unchanged**.

## Catalog

- **229 dorks** across **26 categories** (target: ≥200 dorks / ≥15 categories).
- Each entry has both a `google_query` and a `bing_query`. Bing has no
  `inurl:`/`intext:` operators, so Bing variants use `intitle:` / `inbody:` /
  `filetype:` / `site:` instead (enforced by a unit test).
- Placeholders: `{d}` = target domain, `{target}` = arbitrary free-text target.
- `requires_target: false` marks intrinsically targetless "wide-net" dorks
  (e.g. `filetype:env "DB_PASSWORD"`), which build live URLs even with no domain.

Categories (slug → count): subdomains 8, login_pages 12, exposed_documents 10,
config_files 12, backup_files 10, log_files 8, directory_listing 10,
exposed_databases 10, cloud_storage 9, code_disclosure 10, api_discovery 10,
error_messages 10, version_disclosure 8, vulnerable_components 8,
ssrf_openredirect 7, exposed_services 12, secrets_credentials 10,
pii_sensitive 8, iot_devices 7, webcams_cameras 5, mail_spam_signatures 6,
source_control_exposure 7, wordpress_specific 10, drupal_specific 7,
joomla_specific 7, development_staging 8.

### Example entry

```python
{
  "id": "config-01",
  "category": "config_files",
  "title": "Environment (.env) files",
  "description": "dotenv files that usually hold DB credentials and API keys.",
  "google_query": 'site:{d} (ext:env OR inurl:.env) -inurl:example',
  "bing_query": 'site:{d} filetype:env',
  "severity": "high",           # info | low | medium | high
  "tags": ["config", "env", "secrets"],
  "requires_target": True,
}
```

### Helpers (`dork_catalog.py`)

- `list_categories() -> list[dict]` → `[{slug, name, count, description}, ...]`
- `search_dorks(query, *, category=None, severity=None, tags=None)`, substring +
  facet search (AND across facets).
- `build_queries(dork_id, domain, engine="both", target=None)` →
  `[{engine, engine_name, query, url, placeholder_unfilled}, ...]`.
- `build_all(category, domain, engine="both", target=None)`, every dork in a category.
- `build_many(ids, domain, engine="both", target=None)`, explicit id list.
- `all_tags()`, `get_dork(id)`.

## API (`/api/dorks/*`)

`router = APIRouter(prefix="/api/dorks", tags=["dorks"])`

| Method & path | Description |
|---------------|-------------|
| `GET /api/dorks/categories` | `list_categories()` |
| `GET /api/dorks/tags` | `{tags: [...]}` |
| `GET /api/dorks/search?q=&category=&severity=&tag=&page=&page_size=` | paginated search (`tag` repeatable) |
| `GET /api/dorks/export?domain=&category=&ids=&engine=&format=html\|txt` | downloadable file of clickable dork URLs |
| `GET /api/dorks/{id}?domain=&engine=&target=` | one dork with built queries + URLs |
| `POST /api/dorks/build` | body `{ids:[...], domain, engine, target}` → batch build |
| `POST /api/dorks/build_category` | body `{category, domain, engine, target}` → category build |

**Scope enforcement:** matches `/api/recon/dorks`. When a `domain` is provided
it is checked against the loaded scope via `scope.require_in_scope(scope,
host=domain)`; out-of-scope domains are refused with **HTTP 403**
`{"error":"out_of_scope"}`. Targetless dorks (`requires_target=false`) and
calls with no domain are always allowed. `/export` is registered before the
`/{id}` catch-all so it is not shadowed.

### Backend mounting

`backend/app.py` mounts optional routers with a guarded `try/except ImportError`
block. A matching block for `routes.dorks` was added following that existing
convention (additive only; no other app.py behaviour changed):

```python
try:
    from routes.dorks import router as dorks_router  # type: ignore
    app.include_router(dorks_router)
    logger.info("mounted routes.dorks")
except ImportError:
    logger.info("routes.dorks not present yet; skipping")
```

## Frontend tab

`frontend/tabs/dorks.js` exports `renderDorks(view)` and matches the existing
tab style (panels, chips, `.sev-*` severity colors). It injects its own small
`dk-*` stylesheet once (the shared `style.css` is owned elsewhere).

Layout:
- **Left:** clickable category list with counts.
- **Top:** target-domain input (pre-filled with the first host from
  `/api/scope`) + engine selector. Empty domain shows raw `{d}` templates;
  only targetless dorks get working links.
- **Filters:** search box + severity filter chips (info/low/medium/high).
- **Center:** dork cards (title, severity badge, tags). Expanding a card shows
  the raw Google + Bing query strings (Copy buttons), "Run in Google"/"Run in
  Bing" buttons (open the search in a new tab), and "Add to current engagement".
- **Bottom:** sticky selection bar with a counter and
  "Export selected as HTML" (downloads from `/api/dorks/export`).

### Nav wiring (NOT done here, `index.html` and `app.js` left untouched)

Whoever owns the shell should add the tab. **Nav entry string** for
`frontend/index.html` (inside `<ul class="nav-list" id="nav-list">`):

```html
<li><a href="#dorks" data-tab="dorks"><span class="ico">&#9881;</span><span class="lbl">Dorks</span></a></li>
```

And in `frontend/app.js`:

```js
import { renderDorks } from "/tabs/dorks.js";   // with the other tab imports
// ...
const ROUTES = {
  // ...existing...
  dorks: renderDorks,
};
```

As a fallback, `dorks.js` self-registers a `#dorks` hash handler on `window`,
so the tab still renders if the module is imported but not added to `ROUTES`.
(That fallback only runs if the module is loaded by the page; the import line
above is the clean path.)

## Verification

```bash
# compile
python3 -m py_compile backend/modules/recon/dork_catalog.py \
  backend/routes/dorks.py backend/modules/recon/tests_dorks.py

# catalog size (run from project root)
python3 -c "import sys;sys.path.insert(0,'backend');\
from modules.recon.dork_catalog import CATALOG;\
print('dorks:',len(CATALOG),'categories:',len({d['category'] for d in CATALOG}))"
# -> dorks: 229 categories: 26

# unit tests
cd backend && python3 -m unittest modules.recon.tests_dorks -v   # 30 tests, OK
```

Live smoke test (loopback scope must include the domain you build for):

```bash
curl -s http://127.0.0.1:8912/api/dorks/categories
curl -s "http://127.0.0.1:8912/api/dorks/search?q=login"
curl -s "http://127.0.0.1:8912/api/dorks/build_category" \
  -H 'Content-Type: application/json' -d '{"category":"config_files","domain":"127.0.0.1"}'
```
