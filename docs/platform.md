# Platform layer

The platform layer gives the recon suite a multi-engagement structure:
**Workspaces**, **Assets**, **Notifications**, a **Skills manifest**, and a
**Settings** inventory. It follows the same conventions as the rest of the
backend: JSONL + `fcntl` append-only stores with an in-memory index, thin
FastAPI routers that validate with pydantic and never touch disk directly, and
vanilla ES-module frontend tabs that inject their own CSS.

All stores live under `RECON_REPORTS_DIR` (default `<project>/reports`), the
same directory the reports/engagements stores use.

---

## Modules

| Module | Files | Store file |
|---|---|---|
| `modules/workspaces` | `__init__.py`, `store.py`, `models.py`, `tests.py` | `reports/workspaces.jsonl` |
| `modules/assets` | `__init__.py`, `store.py`, `models.py`, `tests.py` | `reports/assets.jsonl` |
| `modules/notifications` | `__init__.py`, `store.py`, `bus.py`, `tests.py` | `reports/notifications.jsonl` |
| `modules/skills_manifest` | `__init__.py`, `registry.py` |, (hardcoded) |
| `modules/settings` | `__init__.py`, `registry.py` |, (reads env) |

### Workspaces
A workspace is a logical isolation boundary per engagement. One is "current" at
a time, global in-memory process state, exactly like the current scope in
`backend/scope.py` (not persisted; nothing is active on a fresh boot until a
route activates one).

- `Workspace(id="ws_<8hex>", name, description, color, created_at, active_scope_ref, active_engagement_id, tags, deleted)`
- Soft delete = an appended line with `deleted=true`; hidden from `list` by default.
- `set_current_workspace(id)` / `get_current_workspace()` / `current_workspace_id()`.

### Assets
A unified, deduped view of discovered entities across all modules.

- `Asset(id="ast_<10hex>", kind, value, parent_id, source, discovered_at, last_seen_at, workspace_id, tags, metadata, confidence, notes)`
- Dedup key: **(kind, value, workspace_id)**. A repeat bumps `last_seen_at`,
  unions `tags`, merges `metadata`, keeps the higher `confidence`.
- `import_from_sources()` sweeps the other modules' persisted data and
  materializes assets (idempotent via the dedup). It reads, each optional:
  - `reports/findings.jsonl` → one asset per finding target (kind inferred from
    the target: url / ip / port_service / subdomain / domain).
  - the **search** store's pages (`modules.search.store.Store`) → `url` assets
    with their `host` as a parent `subdomain`/`domain` asset.
  - `reports/subdork_results.jsonl` (if the recon orchestrator drops one) →
    `subdomain` assets.
- `graph(root=None)` builds nodes/edges from `parent_id` chains (rooted subtree
  when `root` is given). `stats()` returns counts by kind and by source.

### Notifications
An in-process event **bus** plus a persistent store.

`bus.publish(dict)` (1) normalizes + persists, (2) appends to a 200-item ring
buffer, (3) fans out to every connected SSE client.

Convenience builders for the documented triggers (they do **not** auto-fire -
the owning module calls them where the event happens):

```python
from modules.notifications.bus import publish, finding_added, job_completed, \
    scope_bypass_changed, engagement_status_changed
```

| Trigger | Helper | Fires when |
|---|---|---|
| High/critical finding added | `finding_added(finding)` | severity ∈ {high, critical} |
| Scanner job completes | `job_completed(job)` | a job reaches done/failed |
| Scope bypass toggled | `scope_bypass_changed(enabled, reason=…)` | `set_bypass` is called |
| Engagement status change | `engagement_status_changed(engagement)` | another agent's module changes status |

Any module can nudge the user directly:

```python
from modules.notifications.bus import publish
publish({"level": "critical", "title": "SQLi confirmed", "source": "sqli",
         "ref": {"kind": "finding", "id": fid}})
```

### Skills manifest
A read-only inventory of the suite's **own** capabilities (not Claude-skills):
~20 entries covering the 5 scanners, fuzzer, OWASP, versions, dorks, subdork
recon, Shodan, crawler, search, report mark/export, chat, MCP, and the three
platform capabilities. Hardcoded in `modules/skills_manifest/registry.py`.

### Settings
A read-only inventory of every env var the suite respects, grouped by category
(`llm`, `shodan`, `nvd`, `scope`, `bypass`, `paths`, `server`). Sensitive keys
(`OPENAI_API_KEY`, `SHODAN_API_KEY`, `NVD_API_KEY`, `OTX_API_KEY`) are masked to
`***<last-4>` or `not set`. **Settings are read-only over the API**, changing an
env var requires a process restart.

---

## HTTP API

### `/api/workspaces`
Every response carries an `X-Workspace-Id` header (active workspace id, or `none`).

| Method | Path | Notes |
|---|---|---|
| GET | `/api/workspaces` | list (soft-deleted hidden; `?include_deleted=true`, `?tag=`) |
| POST | `/api/workspaces` | create |
| GET | `/api/workspaces/current` | active workspace or `null` |
| GET | `/api/workspaces/{id}` | detail incl. `counts` {findings, assets, engagements} |
| PATCH | `/api/workspaces/{id}` | update fields |
| POST | `/api/workspaces/{id}/activate` | make current + load its `active_scope_ref` if set |
| POST | `/api/workspaces/deactivate` | clear the current workspace |
| DELETE | `/api/workspaces/{id}` | soft delete |

> Route order matters: `/current` and `/deactivate` are literal paths declared so
> the `/{id}` path parameter can't swallow them.

### `/api/assets`
| Method | Path | Notes |
|---|---|---|
| GET | `/api/assets?kind=&source=&workspace_id=&tag=&q=&limit=` | filtered list |
| GET | `/api/assets/{id}` | single |
| POST | `/api/assets` | manual add (tagged with the active workspace if none given) |
| PATCH | `/api/assets/{id}` | update tags / notes / confidence / metadata |
| POST | `/api/assets/import` | run the cross-module sweep (`?workspace_id=` optional) |
| GET | `/api/assets/graph?root=` | nodes/edges for a tree |
| GET | `/api/assets/stats` | counts by kind / source |

### `/api/notifications`
| Method | Path | Notes |
|---|---|---|
| GET | `/api/notifications?unread=&limit=&since=&workspace_id=` | reverse-chron list + `unread_count` |
| GET | `/api/notifications/stream` | **SSE**, replays the ring buffer, then live events |
| POST | `/api/notifications` | manual notification (useful for Codex via MCP) |
| POST | `/api/notifications/mark_read` | body `{"ids":[...]}` or `{"all":true}` |
| DELETE | `/api/notifications?confirm=yes` | clear all |

### `/api/skills` (read-only)
`GET /api/skills` · `GET /api/skills/{id}` · `GET /api/skills/by_kind/{kind}`

### `/api/settings` (read-only)
`GET /api/settings` (grouped by category) · `GET /api/settings/{key}`

---

## Backend router registration (app.py)

`app.py` mounts `StaticFiles` at `/` **at import time** (its last line), and that
catch-all shadows any router added afterwards. The platform routers must
therefore be included in the **optional-routers section** (alongside
`routes.recon`, `routes.reports`, …), **before** the static mount. `app.py` does
not auto-discover routers, so add these `try/except` blocks there verbatim:

```python
try:
    from routes.workspaces import router as workspaces_router  # type: ignore
    app.include_router(workspaces_router)
    logger.info("mounted routes.workspaces")
except ImportError:
    logger.info("routes.workspaces not present yet; skipping")

try:
    from routes.assets import router as assets_router  # type: ignore
    app.include_router(assets_router)
    logger.info("mounted routes.assets")
except ImportError:
    logger.info("routes.assets not present yet; skipping")

try:
    from routes.notifications import router as notifications_router  # type: ignore
    app.include_router(notifications_router)
    logger.info("mounted routes.notifications")
except ImportError:
    logger.info("routes.notifications not present yet; skipping")

try:
    from routes.skills_api import router as skills_router  # type: ignore
    app.include_router(skills_router)
    logger.info("mounted routes.skills_api")
except ImportError:
    logger.info("routes.skills_api not present yet; skipping")

try:
    from routes.settings_api import router as settings_router  # type: ignore
    app.include_router(settings_router)
    logger.info("mounted routes.settings_api")
except ImportError:
    logger.info("routes.settings_api not present yet; skipping")
```

Until those blocks are added, a temporary launcher mounts them for local runs
(create app, `include_router` each **before** any static mount). The verification
script `verify/verify_platform.py` (not shipped in the repo) does exactly this
and exercises every endpoint.

### Optional `/api/health` field
`/api/health` could optionally include a `workspace` field so the top bar can
show the active engagement. **`app.py` is not edited by this layer**, this is
the suggested change for whoever owns `app.py`:

```python
# in health(), after bypass_info = ...
from modules.workspaces import store as ws_store
ws = ws_store.get_current_workspace()
# add to the returned dict:
"workspace": ({"id": ws["id"], "name": ws["name"], "color": ws["color"]} if ws else None),
```

---

## Frontend registration (app.js / index.html)

Five new tabs live in `frontend/tabs/`: `workspaces.js`, `assets.js`,
`notifications.js`, `skills.js`, `settings.js`. Each injects its own CSS and
degrades gracefully when its router isn't mounted. **`app.js` is not edited by
this layer**; apply this patch to wire them in:

```js
// 1) imports (top of app.js)
import { renderWorkspaces }   from "/tabs/workspaces.js";
import { renderAssets }       from "/tabs/assets.js";
import { renderNotifications} from "/tabs/notifications.js";
import { renderSkills }       from "/tabs/skills.js";
import { renderSettings }     from "/tabs/settings.js";

// 2) ROUTES map
const ROUTES = {
  …,
  workspaces:    renderWorkspaces,
  assets:        renderAssets,
  notifications: renderNotifications,
  skills:        renderSkills,
  settings:      renderSettings,
};
```

And add these `<li>` entries to `#nav-list` in `index.html`:

```html
<li><a href="#workspaces"    data-tab="workspaces"><span class="ico">&#9707;</span><span class="lbl">Workspaces</span></a></li>
<li><a href="#assets"        data-tab="assets"><span class="ico">&#9733;</span><span class="lbl">Assets</span></a></li>
<li><a href="#notifications" data-tab="notifications"><span class="ico">&#9872;</span><span class="lbl">Notifications</span></a></li>
<li><a href="#skills"        data-tab="skills"><span class="ico">&#9881;</span><span class="lbl">Skills</span></a></li>
<li><a href="#settings"      data-tab="settings"><span class="ico">&#9776;</span><span class="lbl">Settings</span></a></li>
```

### Current-workspace top-bar pill (optional app.js patch)
`refreshHealth()` in `app.js` could read the optional `health.workspace` field
(above) and paint a pill, e.g.:

```js
const ws = h.workspace;
if (ws) setPill(document.getElementById("tb-workspace"), "green", "ws: " + ws.name);
```

with a matching `<span id="tb-workspace" class="pill pill-muted">` added to the
top bar in `index.html`. The Workspaces tab already shows the active workspace
with a ring + `ACTIVE` badge, so this is purely a convenience mirror.

---

## Environment variables

This layer adds **no new** env vars. It reuses `RECON_REPORTS_DIR` for its
stores. The Settings module merely *documents* the env vars the rest of the
suite already respects (see `modules/settings/registry.py`): LLM
(`LLM_BACKEND`, `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `OPENAI_MODEL`,
`LLM_DRY_RUN`), Shodan (`SHODAN_API_KEY`), NVD/intel (`NVD_API_KEY`,
`NVD_RATE_LIMIT`, `OTX_API_KEY`, `RECON_NVD_OFFLINE`, `RECON_NVD_CACHE_DIR`),
scope (`RECON_SCOPE_PATH`, `RECON_SCOPE_DIR`), bypass
(`RECON_BYPASS_MAX_MINUTES`, `RECON_BYPASS_AUDIT_STRICT`,
`RECON_SCOPE_AUDIT_LOG`), paths (`RECON_REPORTS_DIR`, `RECON_FRONTEND_DIR`,
`RECON_SEARCH_DB`, `RECON_SCANNERS_DIR`, `RECON_FUZZER_PATH`,
`RECON_PENDING_FINDINGS`, `RECON_CHAT_HISTORY`), and server/MCP (`PORT`,
`RECON_SUITE_URL`, `MCP_*`, `RECON_VERSIONS_*`).

---

## Tests

```
cd backend
python3 -m unittest modules.workspaces.tests modules.assets.tests modules.notifications.tests -v
```

43 tests cover CRUD, dedup, filters, activation, soft-delete, the import sweep
(with the other modules mocked via seeded JSONL files), graph/stats, the SSE bus
fan-out and the trigger builders. `skills_manifest` and `settings` are pure
read-only registries exercised by the endpoint checks.

---

## Caveats

- **Router order.** The platform routers must be included before the `/`
  StaticFiles mount in `app.py`, or GET requests to `/api/*` are shadowed by the
  static handler (404). The documented blocks sit in the right place.
- **Current workspace is in-memory**, like the current scope, it resets on
  restart. Persist "last active" separately if you want it to survive a reboot.
- **`activate` loads a scope by path.** `active_scope_ref` is treated as a
  filesystem path handed to `scope.load_scope`; a missing/invalid path is
  reported in the activate response rather than failing the activation.
- **Findings aren't workspace-scoped** in the reports store (owned by another
  agent), so a workspace's `findings` count is the global total. Assets *are*
  workspace-scoped.
- **Notifications are not auto-fired.** The bus exposes helpers; the owning
  modules must call them at the event site. Wiring those call-sites belongs to
  the modules that own those events (findings, jobs, scope, engagements).
- **SSE through Starlette's `TestClient`** does not cleanly drain an infinite
  generator; test the handler's generator directly (as the verification script
  does) rather than via `TestClient.stream`.
- **Engagement counts** depend on an `modules.engagements` store exposing
  `list_engagements()` with a `workspace_id` on each row; absent that module the
  count is 0.
