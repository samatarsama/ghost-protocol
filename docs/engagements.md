# Engagements ("Tasks")

An engagement is a named pentest / VDP effort: a category, a lifecycle, a
scope file it runs under, and a list of measurable goals. Goals are the
planned sub-tasks. Each one can name the scanner/tool to run and collects the
job ids and finding ids that count toward it.

## Layout

```
backend/modules/engagements/
  models.py     pydantic v2 models (API boundary + stored shape), transition table
  store.py      JSONL store + in-memory index
  progress.py   compute_progress / goal_progress / is_overdue (pure, no I/O)
  tests.py      unit + route tests
backend/routes/engagements.py   FastAPI router, prefix /api/engagements
frontend/tabs/engagements.js    the tab (exports renderEngagements, also default)
reports/engagements.jsonl       the data
```

`app.py` mounts the router with the same defensive block as the other modules:

```python
try:
    from routes.engagements import router as engagements_router
    app.include_router(engagements_router)
except ImportError:
    ...
```

## Frontend wiring (not done here: app.js and index.html belong to the shell)

Nav entry: `{label:"Engagements", hash:"#engagements", module:"/tabs/engagements.js"}`

With the current static router in `app.js` that is three lines:

```js
import { renderEngagements } from "/tabs/engagements.js";
// in ROUTES:
engagements: renderEngagements,
```
```html
<li><a href="#engagements" data-tab="engagements"><span class="ico">&#9873;</span><span class="lbl">Engagements</span></a></li>
```

The renderer takes the `#view` node and returns a cleanup function, like the
dashboard tab. It injects its own `.eng-*` stylesheet once.

## Data model

```
Engagement  id (eng_<12 hex>), name, description, category, status, goals[],
            scope_ref, workspace_id, assignees[], start_date, end_date,
            created_at, updated_at, tags[], notes, previous_status
Goal        id (goal_<8 hex>), title, kind, target, tool, done,
            linked_job_ids[], linked_finding_ids[], linked_at{}, required_count, note
```

Three fields go beyond the original sketch:

| field | why |
|---|---|
| `Goal.tool` | the scanner/tool to run for the goal (`subdork`, `port`, `sqli`, ...) |
| `Goal.linked_at` | linked id -> attach time, so "activity" works even when a job or finding can't be resolved |
| `Engagement.previous_status` | status held before archiving, so Restore puts it back |

Categories: `recon web api mobile cloud network payments admin privesc general`.
Goal kinds: `recon scan manual finding_count custom`.

The id is `eng_` + the first 12 hex chars of `sha256(name \0 created_at)`. Two
engagements with the same name created in the same second get a counter salt
instead of colliding.

### Status transitions

```
draft     -> running, archived
running   -> paused, completed, archived
paused    -> running, completed, archived
completed -> running (reopen), archived
archived  -> draft, running, paused, completed (restore)
```

Setting the current status again is a no-op. Anything else is refused
(`InvalidTransition`, HTTP 409). The first move to `running` stamps
`start_date` if it is empty. Archiving never deletes anything.

## Storage

`reports/engagements.jsonl` (or `$RECON_REPORTS_DIR/engagements.jsonl`) is an
append-only log. Every change appends the whole engagement record and the
last line for an id wins on replay. Goals live inside their engagement, so
removing a goal is an append of the engagement without it.

Each mutation holds the in-process lock and an exclusive `fcntl.flock` on the
log for the whole read-modify-append cycle, and replays the log first if
another process appended since the last look. Reads come from the in-memory
index, which is rebuilt whenever the file's size or mtime changes.

```python
from modules.engagements import store, progress

eid = store.add_engagement({"name": "NRK external attack surface", "category": "recon",
                            "goals": [{"title": "Enumerate subdomains", "kind": "recon", "tool": "subdork"}]})
store.set_status(eid, "running")
gid = store.get(eid)["goals"][0]["id"]
store.attach_job(eid, gid, job_id)
store.mark_goal_done(eid, gid)
progress.compute_progress(store.get(eid))
store.list(status="running", category="recon", workspace_id=None, archived=False)
store.archive(eid); store.unarchive(eid)
```

Also: `update`, `add_goal`, `update_goal`, `remove_goal`, `attach_finding`,
`detach_job`, `detach_finding`. `store.list` is an alias of
`store.list_engagements`. `store.update` refuses `status`, `goals`, `id` and
timestamps; those change only through their own functions.

## Progress

Per goal:

| goal | fraction |
|---|---|
| ticked (`done`) | 1.0 |
| has `required_count` | `min(count / required_count, 1.0)` |
| otherwise | 0.0 (attachments are evidence, not completion) |

`count` depends on kind: `finding_count` counts attached findings, `recon` and
`scan` count attached jobs, `manual` and `custom` count both. A count goal that
reaches its target counts as done without being ticked.

The engagement fraction is the mean of the goal fractions. `done`/`total` are
whole goals (the "3/5" label).

```json
{"fraction": 0.3333, "percent": 33, "done": 1, "total": 3, "label": "1/3",
 "by_goal": [{"id": "goal_59dbf739", "done": true, "fraction": 1.0, "count": 0, "required_count": null}],
 "activity": 1, "last_activity": "2026-12-06T16:54:53Z", "overdue": false}
```

`activity` is the number of distinct linked jobs + findings touched in the
last 24 hours: attached within the window, or (when the record resolves)
started / finished / last seen within it. The list is sorted by it.
`overdue` is true when `end_date` is before today and the engagement is not
completed or archived.

## API

All under `/api/engagements`.

| method + path | body | notes |
|---|---|---|
| `POST ""` | `name`, `description`, `category`, `scope_ref`, `goals[]`, `assignees`, `tags`, `start_date`, `end_date`, `notes`, `workspace_id` | 201, returns full detail |
| `GET ""` | query `status`, `category`, `workspace_id`, `archived` | list with `progress`, most active first |
| `GET /stats` | | `by_status`, `by_category`, `active[]`, `overdue[]`, counts |
| `GET /scope_files` | | `.json` files in the scope directory, for the picker |
| `GET /{id}` | | detail: `progress`, `linked_jobs[]`, `linked_findings[]`, `scope` |
| `PATCH /{id}` | `name`, `description`, `category`, `assignees`, `notes`, `tags`, `start_date`, `end_date`, `scope_ref` | only sent fields change; status is not patchable |
| `POST /{id}/status` | `{"status": "running"}` | 409 on an illegal transition |
| `POST /{id}/load_scope` | | loads `scope_ref` as the suite's current scope |
| `POST /{id}/goals` | `title`, `kind`, `target`, `tool`, `required_count`, `note` | 201 |
| `PATCH /{id}/goals/{goal_id}` | `done`, `title`, `required_count`, `note`, `target`, `kind`, `tool` | `"required_count": null` clears it |
| `POST /{id}/goals/{goal_id}/attach` | `{"job_id": "..."}` or `{"finding_id": "..."}` | idempotent |
| `POST /{id}/goals/{goal_id}/detach` | same | |
| `DELETE /{id}/goals/{goal_id}` | | |

Goal routes return `{"goal": ..., "engagement": <detail>}` so a client can
repaint without a second request.

`archived=false` (default) hides archived engagements; `archived=true` returns
only archived ones.

### Linked records

Attach stores the id as given and does not check that it exists, so a job
that is still running or a finding from a module that isn't loaded can be
attached. On read, each id is resolved:

- jobs: the live registry in `jobs.py`, then `reports/jobs.jsonl` (the
  registry is in-memory, so the log is all that survives a restart). The
  result blob is left out.
- findings: `modules.reports.store.get_finding`.

Entries carry `resolved: true|false`, the `goal_ids` they are attached to,
and `linked_at`.

### Scope

`scope_ref` is a path relative to the scope directory (`nrk.json`;
`scope/nrk.json` and an absolute path into that directory also work). The
directory is `$RECON_SCOPE_DIR`, else the directory of `$RECON_SCOPE_PATH`,
else `recon_suite/scope/`.

`load_scope` reads the file and passes it to the scope module's own
`POST /api/scope` handler, so it becomes the current scope and is saved to
`scope/current.json`, exactly as if it had been pasted into the Scope tab.
It refuses, without touching the current scope:

- a path that resolves outside the scope directory, including through a symlink (400)
- a file that is not `.json`, not valid JSON, or has none of `hosts` / `ports` / `url_prefixes` (400)
- a missing file (404)

## Workspace contract

The workspace module is separate. This module only reads an id:

- `X-Workspace-Id` request header, optional on every endpoint. Empty or the
  literal `none` (what the workspace router sends when nothing is active)
  means no workspace. Ids must match `[A-Za-z0-9._:-]{1,128}`; anything else
  is a 400.
- **Create** stores `body.workspace_id`, else the header, else `null`.
- **List / stats** filter to that workspace when the header is present. The
  `workspace_id` query parameter on the list overrides the header. With a
  workspace selected, engagements that have no workspace are not listed.
- **Single-engagement endpoints** return 404 when the engagement belongs to a
  different workspace than the header. Engagements with no workspace, and
  requests with no header, are not restricted.
- The server-side "active workspace" is never consulted; isolation applies
  only when the caller sends the header. The tab asks
  `GET /api/workspaces/current` on load and, if it returns an object with an
  `id`, sends that id on every request and shows a "Workspace: name" chip
  that can be switched off to see everything.
- `modules.engagements.store.list_engagements()` returns records with
  `workspace_id`, which is what the workspace router's counts read.

## The tab

- Summary line: running / paused / draft / completed / overdue.
- Filters: Current | Archived, status chips (any combination), category, search
  over name, id, description, tags, assignees and scope.
- Table: short id (click to copy), name with an overdue marker, category,
  status, goals "3/5" with a bar, last activity, scope file, actions
  (expand, start / pause / resume / complete / reopen, archive / restore).
- Expanded row: description, goals with checkboxes, per-goal kind, tool,
  count and target, linked jobs and findings (click to see the real record,
  x to detach), attach by id, remove goal, add goal inline, Load scope,
  notes that save on blur.
- New engagement dialog: name, description, category, deadline, scope file
  picker (or a typed path), editable goal list, and four goal templates:
  Standard web recon (4), API audit (5), Web app test (5), VDP sprint (4).

## Tests

```
cd backend
python3 -m unittest modules.engagements.tests -v
```

65 tests: CRUD, replay, cross-process writes, status transitions, archive and
restore, list filters (status, category, workspace, archived), goal add /
update / attach / detach / remove, progress with and without
`required_count`, activity, overdue, model validation, and every route
including the workspace header and the `load_scope` refusals. Everything
runs in a temp directory.
