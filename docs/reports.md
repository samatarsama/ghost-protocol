# Reports & Marking subsystem

Findings storage, the "mark for deeper testing" workflow, aggregation, and
export (HTML / JSON / Markdown). No database, two append-only JSONL logs.

## Layout

```
backend/modules/reports/
  models.py        pydantic v2 models (API boundary + stored shapes)
  store.py         JSONL-backed storage + in-memory index
  marking.py       deep-test marking workflow
  export.py        export_json / export_markdown / export_html (+ tiny md renderer)
  templates/report.html   standalone dark-mode HTML template
  tests.py         unit tests
backend/routes/reports.py  FastAPI router (mounted by app.py)
reports/
  findings.jsonl   every finding ever submitted
  marks.jsonl      marks + full note history
```

`app.py` mounts the router:

```python
from routes.reports import router as reports_router
app.include_router(reports_router)
```

## Storage model

Both files are **append-only logs**. A record is never rewritten in place; to
update one (bump a finding's `seen_count`, add a note to a mark) we append a
fresh line with the same `id`. On startup the store replays each file into an
in-memory index where the **last line for an id wins**. Writes hold an
exclusive `fcntl.flock`; reads are served from the index.

**Finding id** = first 12 hex chars of `sha256(source|target|title|payload)`.
Two submissions that agree on those four collapse to one finding: a repeat
bumps `seen_count` and refreshes `last_seen` (dedup) instead of inserting.

Override the storage directory with `RECON_REPORTS_DIR` (the tests use this to
run against a temp dir). After changing it at runtime, call
`store.reset_for_tests()`.

### Finding shape (stored)

```json
{
  "id": "89e2ee7095c6", "source": "sqli", "target": "shop.example.com",
  "title": "SQLi in id param", "severity": "critical",
  "evidence": "...", "payload": "...", "response_snippet": "...",
  "detected_at": "2026-...Z", "first_seen": "...Z", "last_seen": "...Z",
  "seen_count": 3
}
```

`severity` ∈ `info|low|medium|high|critical`.
`source` ∈ `shodan|subdork|sqli|xss|port|prompt_injection|fuzzer`.

## Marking workflow

One mark per finding (id = `"m" + sha256(finding_id)[:11]`). Re-marking an
already-marked finding updates it rather than duplicating.

- `mark(finding_id, *, reason, priority="medium", plan="")`, `priority` ∈ `low|medium|high|urgent`.
- `update_mark(mark_id, *, note=None, status=None, plan=None)`, `status` ∈ `open|in_progress|done|dismissed`.
  - **`note`** is *appended* to the note log, each with a timestamp, never overwritten.
  - **`plan`** is a single living document (the attack plan) and is *replaced*.
- `list_marks(*, status=None)`, each row is the mark joined with its full
  `finding`, priority-sorted (urgent first).

## API (prefix `/api/reports`)

| Method | Path | Purpose |
|--------|------|---------|
| GET  | `/api/reports` | list findings; query `target`, `source`, `severity`, `marked` (bool) |
| GET  | `/api/reports/stats` | dashboard counts (by severity/source/status, unique targets, latest) |
| GET  | `/api/reports/marks` | list marks; query `status` |
| GET  | `/api/reports/export` | `format=html\|json\|markdown`, `include_unmarked=bool` |
| GET  | `/api/reports/{id}` | single finding + its marks |
| POST | `/api/reports/finding` | push a finding (used by recon modules) |
| POST | `/api/reports/mark` | `{finding_id, reason, priority, plan}` |
| PATCH| `/api/reports/mark/{mark_id}` | `{note?, status?, plan?}` |
| POST | `/api/reports/import` | `{path}`, import a `pending_findings.jsonl` |

The literal `/export` route is registered before `/{finding_id}` so it isn't
swallowed by the path parameter. `html` and `markdown` exports are served with
`Content-Disposition: attachment`; `json` is served inline.

### Import fallback

When the recon orchestrator can't reach this API it writes findings to a
`pending_findings.jsonl` (one `FindingSubmission` per line). `POST
/api/reports/import {"path": "..."}` reads that file and submits each line;
malformed lines are counted in `skipped` and don't abort the import.

## Export

- `export_json(findings, marks)`, pretty JSON with a summary header + full data.
- `export_markdown(findings, marks)`, summary, a marked-items section (plan + notes), then findings grouped per target and severity-sorted.
- `export_html(findings, marks)`, standalone dark-mode page from `templates/report.html`:
  summary header with per-severity chips, a sidebar table of contents, marked
  items pinned to the top with a **DEEP TEST** badge and their plan rendered
  from Markdown, per-target collapsible sections, and print-friendly CSS.

The Markdown→HTML renderer in `export.py` (`md_to_html`) is a small, dependency-free
subset (headings, lists, bold/italic/code, links) that **escapes input first**,
so a plan can't inject markup.

## Tests

```bash
cd backend
python3 -m unittest modules.reports.tests -v
```

Covers dedup/`seen_count`, filter combinations, note-history append (incl.
survival across a reload), and non-empty JSON/Markdown/HTML export for a seed
of 5 findings + 2 marks. 21 tests.

## Dependencies

`pydantic` v2 and `fastapi` only, both already present. No DB, no ORM.
