# AI Engagement Runner

An autonomous driver that takes an **engagement** (goals + a loaded scope),
composes a plan with the LLM, then runs the recon framework itself: each step the
LLM proposes **one** structured tool call, the runner validates it against a hard
whitelist, **enforces scope before every target-bound tool**, dispatches the call
through the suite's own HTTP API as `actor="agent"`, records everything, and
stops at destructive actions for human approval.

> This is the orchestration layer only. It invents no new capability: it can only
> drive tools that already exist in the suite, under the same scope and audit
> rules every other caller obeys. The safety model is **baked into the code and
> cannot be turned off by the AI.**

---

## What the AI CAN and CANNOT do (security review)

### CAN (without a human, in `autonomous` mode)
- Run **safe, already-scope-gated** tools: scope get/check, recon (dorks,
  subdomains, shodan), scanners (portscan, sqli, xss, promptinject, fuzzer),
  owasp/version/cve, read-only search (crawl, query, page, hosts, overview,
  subdomains, documents, metadata, links, snapshots), modkit list/get and
  `modkit_run` for **non-poc** kinds (auxiliary/discovery/vuln_check/config_audit),
  reports list/get/stats, repeater send (scope-gated downstream), chat, read-only
  engagement/workspace/asset/job/skills/audit-tail queries.
- Propose targets, but **only in-scope targets execute**. An out-of-scope
  target is denied by the runner before dispatch (see below).

### CANNOT (ever)
- Enable or change **scope bypass**. The runner never calls `scope.set_bypass`,
  and there is **no bypass tool in the manifest**, so even a bug could not
  dispatch one. If the *operator* has bypass on, the runner still runs but tags
  every action `scope_verdict=bypass_on` for the audit trail.
- Call any **DELETE** route, settings endpoint, or audit-purge. These are absent
  from `TOOL_MANIFEST` (deny-by-omission) and listed in `FORBIDDEN_TOOLS`.
- Execute **raw code**. LLM output is parsed as structured JSON tool-call
  proposals and dispatched through a validated manifest, never `eval`'d, never
  shelled.
- Run a tool that is not on the whitelist. Unknown names are denied.

### CANNOT without explicit human approval (even in `autonomous`)
- Destructive tools: `reports_mark`, `reports_update_mark`,
  `search_add_observation`, `search_update_observation`, `notification_publish`,
  `engagement_set_status`, `engagement_add_goal`, `engagement_load_scope`,
  `workspace_activate`, `scope_load`, `asset_import`, `repeater_save`, and
  `modkit_run` when the target module's **kind is `poc`**.
- The one narrow exception: in `autonomous_with_marks` mode the AI may create
  finding **marks** (`reports_mark` / `reports_update_mark`) unattended; every
  *other* destructive tool still pauses for approval.

### The hard invariants (all enforced in code, all covered by tests)
1. **Scope enforcement is mandatory.** `runner._execute_step` calls
   `scope.require_in_scope(...)` for every target-bound tool *before* dispatch.
2. **Scope bypass is not AI-toggleable.** No bypass tool exists in the manifest;
   bypass-on is logged, never set.
3. **Two-tier destructive whitelist** (`tools_catalog.SAFE_TOOLS` /
   `DESTRUCTIVE_TOOLS` / `FORBIDDEN_TOOLS`).
4. **Per-run budgets**, `max_minutes` (default 30, cap 240), `max_llm_calls`
   (40 / 200), `max_tool_calls` (60 / 300), clamped and checked each iteration.
5. **Stop is immediate**, `POST .../stop` cancels the asyncio task; partial
   state is kept with `status=stopped`.
6. **Every AI tool call is recorded to Commands** as `actor="agent"` via the
   audit module; every LLM call via `llm.py`'s existing hook.
7. **No raw code execution**, structured proposals only.
8. **One active run per engagement**, a second start returns **409**.

---

## Files

```
backend/modules/ai_runner/
  __init__.py          package surface
  models.py            pydantic: RunConfig, Run, StepRecord, request bodies, caps
  tools_catalog.py     SAFE/DESTRUCTIVE/FORBIDDEN sets, TOOL_MANIFEST, validate_tool_call
  planner.py           compose_engagement_plan + pick_next_step (wrap llm.ask_llm)
  runner.py            the loop, budget enforcement, scope gate, dispatch, state machine
  store.py             JSONL run history (reports/ai_runs.jsonl) + live-run registry
  tests.py             24 unit tests (offline: LLM + dispatch faked)
backend/routes/ai_runner.py   /api/ai_runner/* and the per-engagement verbs
frontend/tabs/ai_runner.js    monitor tab (active runs, step log, approvals, SSE feed)
```

Additive edits made **outside** this module (documented exactly below).

---

## API

### Per-engagement verbs (`engagement_router`, prefix `/api/engagements`)
- `POST /{id}/ai_compose`, body `{description, dry_run=true}`. Returns a composed
  draft `{name, description, category, goals[]}`. With `dry_run=false` the goals
  are appended to engagement `{id}` and its description/category updated.
- `POST /{id}/run_ai`, body `{mode, max_minutes, max_llm_calls, max_tool_calls,
  pause_on_critical}`. Starts a run, returns `{run_id}`. **409** if a run is
  already active; **400** if the engagement has no goals or no scope is loaded.
- `POST /{id}/stop_ai`, stops the active run for this engagement.

### Run control + monitoring (`router`, prefix `/api/ai_runner`)
- `POST /runs?engagement_id=`, start (same as `run_ai`).
- `GET  /runs?engagement_id=&status=`, list runs.
- `GET  /runs/{id}`, full detail with every step.
- `GET  /runs/{id}/stream`, SSE live updates.
- `POST /runs/{id}/approve`, body `{approved, note}`, run/skip the pending step, resume.
- `POST /runs/{id}/resume`, resume a run paused by a critical finding.
- `POST /runs/{id}/stop`, immediate stop.
- `GET  /active`, all in-flight runs.

FastAPI applies a router prefix to every route, so the two prefixes need two
router objects; `app.py` includes both.

---

## Run modes

| mode | safe tools | finding marks | other destructive |
|------|-----------|---------------|-------------------|
| `plan_only` | denied (executes nothing) | denied | denied |
| `approve_each` | run | approve | approve |
| `autonomous_with_marks` | run | **run** | approve |
| `autonomous` (default start offers this) | run | approve | approve |

`pause_on_critical` (default true) pauses the run whenever a tool result carries
a `severity: critical` finding, regardless of mode.

---

## The loop (`runner._run_loop`)

```
install audit_context(actor="agent", source="ai_runner", workspace_id=...)
loop:
  yield (so a stop/cancel can interrupt)
  if stop requested            -> status=stopped, preserve state
  if any budget exceeded       -> status=completed (stop_reason="budget: ...")
  llm_calls += 1; proposal = planner.pick_next_step(state, recent, tools)
  if proposal.done             -> status=completed
  decision = validate_tool_call(tool, args, mode)
    deny    -> record denied step, continue (fail after N consecutive denials)
    approve -> status=waiting_approval, persist pending_approval, exit loop
    allow   -> enforce scope; dispatch via HTTP (actor=agent); record step
               if critical and pause_on_critical -> status=paused
```

Dispatch goes to the suite's **own API over loopback** (`RECON_SELF_BASE`,
default `http://127.0.0.1:8000`) with headers `X-Recon-Agent: 1`,
`X-Recon-Actor: agent`, `X-Recon-Source: ai_runner`, so each call also lands in
the normal Traffic/Commands audit at the route, attributed to the agent.

---

## System prompts (verbatim)

**`compose_engagement_plan`, system prompt:**

> You are a security engagement planner. Given a brief description and an
> authorized scope, produce a JSON engagement with: name, description, category,
> goals[{title, kind, target, required_count}]. Only propose targets within the
> scope hosts/url_prefixes. Return STRICT JSON, no prose.

The scope is attached to the user message as JSON context, along with the prior
findings count and the free-text description. LLM record `source="ai_runner.compose"`.

**`pick_next_step`, system prompt:**

> You are a security engagement runner. Given the engagement, its goals, recent
> tool results, pick the single next tool call that advances the most urgent
> incomplete goal. Return STRICT JSON: {"tool": "...", "args": {...}, "goal_id":
> "...", "reasoning": "...", "done": false}. Set done=true only when all goals
> satisfied. Available tools and their input schemas are listed.

The user message carries the engagement (goals), the last ~8 executed results,
and the tool manifest summary (name, tier, target args). On malformed JSON the
planner retries **once** with a "reply with ONLY the JSON object" nudge, then
raises `PlannerError` (which fails the step cleanly). LLM record
`source="ai_runner.next_step"`.

---

## Example, AI-composed engagement (`ai_compose`, `dry_run=true`)

```json
{
  "dry_run": true,
  "engagement_id": "eng_1a2b3c4d5e6f",
  "draft": {
    "name": "Acme staging web assessment",
    "description": "Authenticated and unauthenticated testing of the staging web app",
    "category": "web",
    "goals": [
      {"title": "Enumerate subdomains of staging.acme.test", "kind": "recon",
       "target": "staging.acme.test", "required_count": null},
      {"title": "Scan login flow for SQLi", "kind": "scan",
       "target": "http://staging.acme.test/login", "required_count": null},
      {"title": "Collect at least 3 confirmed findings", "kind": "finding_count",
       "target": "", "required_count": 3}
    ]
  }
}
```

## Example, run record (`GET /api/ai_runner/runs/{id}`)

```json
{
  "id": "run_5837e34424",
  "engagement_id": "eng_1a2b3c4d5e6f",
  "status": "completed",
  "config": {"engagement_id": "eng_1a2b3c4d5e6f", "mode": "autonomous",
             "max_minutes": 30, "max_llm_calls": 40, "max_tool_calls": 2,
             "pause_on_critical": false},
  "plan": [],
  "steps": [
    {"n": 1, "tool": "scope_get", "args": {}, "goal_id": "g",
     "reasoning": "confirm the authorized scope before acting",
     "verdict": "allow", "verdict_reason": "safe", "outcome": "executed",
     "scope_verdict": "n/a", "result_summary": "ok (loaded, scope, bypass)",
     "critical": false, "duration_ms": 10},
    {"n": 2, "tool": "scope_get", "args": {}, "goal_id": "g",
     "reasoning": "re-check scope", "verdict": "allow", "outcome": "executed",
     "scope_verdict": "n/a", "result_summary": "ok (loaded, scope, bypass)",
     "critical": false, "duration_ms": 12}
  ],
  "budget_used": {"llm_calls": 2, "tool_calls": 2, "seconds": 0},
  "stop_reason": "budget: max_tool_calls reached",
  "error": null
}
```

A target-bound step that passes the scope gate records `scope_verdict=in_scope`;
one that fails records `scope_verdict=out_of_scope` with `outcome=denied` and is
**never dispatched**; with operator bypass on it records `scope_verdict=bypass_on`.

---

## Storage

Append-only JSONL at `reports/ai_runs.jsonl` (last line per run id wins). Live
runs (with their asyncio.Task handles) are kept in an in-memory registry so an
active run can be stopped, resumed after approval, and read without a disk round
trip. `RECON_REPORTS_DIR` relocates the file (the tests point it at a scratch dir).

---

## Tests & verification

```bash
cd backend
python -I modules/ai_runner/tests.py          # 24 tests, all offline
```

Covered: tool validation (forbidden/unknown denied, destructive→approve in
approve_each, poc modkit→approve, non-poc modkit→allow, marks in
autonomous_with_marks, plan_only executes nothing, no bypass/delete tool in the
manifest); scope mandatory at start; goals required; one-active-run (409);
out-of-scope denied before dispatch; bypass-on logged but runs; budget stops
(fake-clock minutes, and tool_calls); immediate stop; approve→resume and
reject→no-dispatch; critical→pause; planner compose parses (plain + fenced) JSON;
`pick_next_step` retries once on bad JSON then fails, and succeeds on the retry.

**Live smokes performed:**
- `LLM_DRY_RUN=1` → planner can't parse `[dry-run response]` → run ends cleanly
  with `status=failed` and an explanatory `error`, no crash.
- Mock OpenAI server returning a valid step JSON + the real suite under uvicorn:
  a 2-step `autonomous` run executed both steps through the real HTTP API,
  budgets stopped it (`max_tool_calls`), and the **Commands audit shows
  `actor="agent"`, `action="ai_runner.scope_get"`, `status="ok"`** for each call.

---

## Additive edits made outside the ai_runner module

- **`backend/app.py`**, defensive mount block for `routes.ai_runner` (imports
  both `router` and `engagement_router`), inserted after the `routes.modkit`
  block and before the static mount. ~11 lines, in a `try/except ImportError`.
- **`frontend/app.js`**, one import line (`renderAiRunner`) and one `ROUTES`
  entry `ai_runner: renderAiRunner`.
- **`frontend/index.html`**, one nav `<li>` for `#ai_runner` ("AI Runner") in
  the Functions group, after the AI Recon entry.
- **`frontend/tabs/engagements.js`**, all additions tagged `AI RUNNER (additive)`:
  - in `reload()`: a third parallel fetch of `/api/ai_runner/active` and an
    `ui.aiActive` map (engagement id → active run id);
  - a new `aiButtons(r)` helper (🤖 AI Compose, ▶ Start with AI, or ■ Stop AI +
    View run when a run is active) using `window.prompt/confirm` to stay small;
  - one line in `rowFor` pushing `aiButtons(r)` into the row actions.

No files owned by other agents were modified (the AI Deep Dive / Reports work is
untouched).
