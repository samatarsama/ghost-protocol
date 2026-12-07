/* Engagements tab, named pentest / VDP efforts with goals, progress and a
   lifecycle (draft → running ⇄ paused → completed, archive at any point).

   Backend: /api/engagements/*  (routes/engagements.py)

   Wiring (app.js):
     import { renderEngagements } from "/tabs/engagements.js";
     ROUTES.engagements = renderEngagements;
   or lazily, from a nav entry {label:"Engagements", hash:"#engagements",
   module:"/tabs/engagements.js"}, the module's default export is the renderer.

   Workspace: if the workspace module is loaded, GET /api/workspaces/current
   names the active workspace and every request here carries its id in the
   X-Workspace-Id header. Without that module nothing is sent. */

import { api, el, clear, toast, fmtTime, isModuleMissing, refreshHealth, sevClass } from "/app.js";

const BASE = "/api/engagements";

const STATUS_CHIPS = ["draft", "running", "paused", "completed"];
const STATUS_PILL = { draft: "muted", running: "green", paused: "amber", completed: "violet", archived: "muted" };
const CATEGORIES = ["recon", "web", "api", "mobile", "cloud", "network", "payments", "admin", "privesc", "general"];
const GOAL_KINDS = ["manual", "recon", "scan", "finding_count", "custom"];
const KIND_LABEL = { manual: "manual", recon: "recon", scan: "scan", finding_count: "finding count", custom: "custom" };

/* Preset goal sets for the "New engagement" dialog. `tool` names a scanner
   or tab in this suite, so a goal says what to run for it. */
const PRESETS = [
  { name: "Standard web recon", category: "recon", goals: [
    { title: "Enumerate all public subdomains", kind: "recon", tool: "subdork" },
    { title: "Port scan the live hosts", kind: "scan", tool: "port" },
    { title: "Fingerprint versions and check known CVEs", kind: "scan", tool: "versions" },
    { title: "Dork for exposed files, panels and backups", kind: "recon", tool: "dorks" },
  ] },
  { name: "API audit", category: "api", goals: [
    { title: "Map endpoints and published API docs", kind: "recon", tool: "search" },
    { title: "Fuzz for hidden paths and parameters", kind: "scan", tool: "fuzzer" },
    { title: "Test parameters for injection", kind: "scan", tool: "sqli" },
    { title: "Review authentication and object-level authorization by hand", kind: "manual" },
    { title: "Walk the OWASP checklist", kind: "scan", tool: "owasp" },
  ] },
  { name: "Web app test", category: "web", goals: [
    { title: "Scan inputs for reflected and stored XSS", kind: "scan", tool: "xss" },
    { title: "Scan parameters for SQL injection", kind: "scan", tool: "sqli" },
    { title: "Walk the OWASP checklist", kind: "scan", tool: "owasp" },
    { title: "Review session handling and access control by hand", kind: "manual" },
    { title: "Confirm 3 findings", kind: "finding_count", required_count: 3 },
  ] },
  { name: "VDP sprint", category: "general", goals: [
    { title: "Confirm scope and reporting window with the programme", kind: "manual" },
    { title: "Run an AI-assisted recon sweep", kind: "recon", tool: "ai_recon" },
    { title: "Check internet-facing exposure", kind: "recon", tool: "shodan" },
    { title: "Report 5 validated findings", kind: "finding_count", required_count: 5 },
  ] },
];

const CSS = `
.eng-toolbar { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 12px; }
.eng-toolbar select { width: auto; min-width: 150px; }
.eng-toolbar input[type=search] { width: 220px; }
.eng-seg { display: inline-flex; border: 1px solid var(--border); border-radius: var(--radius-sm); overflow: hidden; }
.eng-seg button { background: var(--panel-alt); color: var(--fg-dim); border: 0; padding: 6px 12px; font: inherit; font-size: 12px; cursor: pointer; }
.eng-seg button + button { border-left: 1px solid var(--border); }
.eng-seg button[aria-pressed=true] { background: var(--accent-dim); color: var(--fg); }
.eng-spacer { flex: 1; }
.eng-summary { display: flex; flex-wrap: wrap; gap: 18px; margin: 0 0 14px; font-size: 12px; color: var(--fg-muted); }
.eng-summary b { color: var(--fg); font-size: 15px; font-weight: 600; margin-right: 5px; font-variant-numeric: tabular-nums; }
.eng-summary .eng-warn b { color: var(--red); }
.eng-tablewrap { overflow-x: auto; }
.eng-table td { vertical-align: middle; }
.eng-id { font-family: var(--mono); font-size: 11.5px; color: var(--fg-dim); background: none; border: 0; padding: 0; cursor: pointer; }
.eng-id:hover { color: var(--accent); }
.eng-name { font-weight: 600; }
.eng-name-sub { color: var(--fg-muted); font-size: 11.5px; margin-top: 2px; max-width: 340px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.eng-overdue { color: var(--red); background: var(--red-bg); border: 1px solid rgba(248,81,73,.3); border-radius: 4px; font-size: 10.5px; font-weight: 600; padding: 0 5px; margin-left: 7px; text-transform: uppercase; letter-spacing: .4px; }
.eng-prog { display: flex; align-items: center; gap: 8px; min-width: 120px; }
.eng-prog-label { font-family: var(--mono); font-size: 12px; font-variant-numeric: tabular-nums; min-width: 30px; }
.eng-bar { flex: 1; height: 6px; min-width: 60px; background: var(--border-soft); border-radius: 3px; overflow: hidden; }
.eng-bar > i { display: block; height: 100%; background: var(--accent); border-radius: 3px; transition: width .2s; }
.eng-bar.full > i { background: var(--green); }
.eng-scope { cursor: default; max-width: 150px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; vertical-align: middle; }
.eng-scope.missing { color: var(--amber); border-color: rgba(210,153,34,.4); }
.eng-actions { display: flex; gap: 5px; justify-content: flex-end; white-space: nowrap; }
.eng-toggle { width: 26px; padding: 4px 0; font-family: var(--mono); }
.eng-detail-row > td { background: var(--bg-alt); padding: 14px 16px 16px 44px !important; }
.eng-detail-row:hover { background: none !important; }
.eng-detail { display: grid; grid-template-columns: minmax(0, 2fr) minmax(220px, 1fr); gap: 18px; }
@media (max-width: 900px) { .eng-detail { grid-template-columns: 1fr; } .eng-detail-row > td { padding-left: 16px !important; } }
.eng-h { font-size: 11px; text-transform: uppercase; letter-spacing: .4px; color: var(--fg-muted); font-weight: 600; margin: 0 0 7px; }
.eng-desc { white-space: pre-wrap; color: var(--fg-dim); font-size: 12.5px; margin: 0 0 14px; overflow-wrap: anywhere; }
.eng-goals { list-style: none; margin: 0 0 10px; padding: 0; display: flex; flex-direction: column; gap: 6px; }
.eng-goal { background: var(--panel); border: 1px solid var(--border-soft); border-radius: var(--radius-sm); padding: 8px 10px; }
.eng-goal-head { display: flex; align-items: flex-start; gap: 9px; }
.eng-goal-head input[type=checkbox] { margin-top: 3px; width: auto; flex-shrink: 0; }
.eng-goal-title { flex: 1; font-size: 13px; overflow-wrap: anywhere; }
.eng-goal.done .eng-goal-title { color: var(--fg-muted); text-decoration: line-through; }
.eng-goal-meta { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin: 6px 0 0 26px; font-size: 11.5px; color: var(--fg-muted); }
.eng-link { display: inline-flex; align-items: center; gap: 4px; font-family: var(--mono); font-size: 11px; padding: 1px 3px 1px 7px; border-radius: 4px; background: var(--panel-alt); border: 1px solid var(--border); color: var(--fg-dim); }
.eng-link button { background: none; border: 0; color: inherit; font: inherit; cursor: pointer; padding: 0; }
.eng-link .eng-link-open:hover { color: var(--accent); text-decoration: underline; }
.eng-link .eng-link-x { color: var(--fg-muted); padding: 0 3px; }
.eng-link .eng-link-x:hover { color: var(--red); }
.eng-link.unresolved { border-style: dashed; }
.eng-mini { background: none; border: 0; color: var(--fg-muted); font: inherit; font-size: 11.5px; cursor: pointer; padding: 0 2px; }
.eng-mini:hover { color: var(--accent); }
.eng-mini.danger:hover { color: var(--red); }
.eng-inline { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin: 7px 0 0 26px; }
.eng-inline input, .eng-inline select { width: auto; padding: 4px 7px; font-size: 12px; }
.eng-inline input[type=text] { flex: 1; min-width: 150px; }
.eng-inline input[type=number] { width: 76px; }
.eng-addgoal { margin-left: 0; }
.eng-peek { margin: 7px 0 0 26px; }
.eng-peek:empty { display: none; }
.eng-peek .pre-panel { max-height: 200px; font-size: 11.5px; }
.eng-side dl { margin: 0 0 14px; display: grid; grid-template-columns: auto 1fr; gap: 5px 12px; font-size: 12.5px; }
.eng-side dt { color: var(--fg-muted); }
.eng-side dd { margin: 0; overflow-wrap: anywhere; }
.eng-side textarea { min-height: 64px; font-size: 12.5px; }
.eng-modal-back { position: fixed; inset: 0; background: rgba(0,0,0,.55); z-index: 40; display: flex; align-items: flex-start; justify-content: center; padding: 6vh 16px 16px; overflow: auto; }
.eng-modal { background: var(--panel); border: 1px solid var(--border); border-radius: var(--radius); width: 100%; max-width: 640px; padding: 18px 20px; box-shadow: 0 18px 50px rgba(0,0,0,.45); }
.eng-modal h2 { margin: 0 0 14px; font-size: 15px; font-weight: 600; }
.eng-modal .form-grid { margin-bottom: 12px; }
.eng-modal-goals { display: flex; flex-direction: column; gap: 6px; margin: 8px 0; }
.eng-modal-goal { display: flex; gap: 6px; align-items: center; }
.eng-modal-goal input[type=text] { flex: 1; }
.eng-modal-goal select { width: 130px; flex-shrink: 0; }
.eng-modal-goal input[type=number] { width: 70px; flex-shrink: 0; }
.eng-modal-foot { display: flex; justify-content: flex-end; gap: 8px; margin-top: 16px; }
.eng-err { color: var(--red); font-size: 12px; min-height: 16px; margin-top: 8px; }
`;

function injectStyles() {
  if (document.getElementById("eng-styles")) return;
  document.head.append(el("style", { id: "eng-styles", text: CSS }));
}

/* ------------------------------------------------------------------ helpers */

function errText(e) {
  const d = e && e.body && e.body.detail;
  if (typeof d === "string") return d;
  if (Array.isArray(d) && d.length) {
    return d.map((x) => `${(x.loc || []).slice(1).join(".") || "body"}: ${x.msg}`).join("; ");
  }
  return (e && e.message) || String(e);
}

function ago(iso) {
  if (!iso) return "-";
  const t = new Date(iso).getTime();
  if (isNaN(t)) return String(iso);
  const s = Math.max(0, Math.round((Date.now() - t) / 1000));
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  if (s < 86400 * 30) return `${Math.floor(s / 86400)}d ago`;
  return new Date(t).toLocaleDateString();
}

const shortId = (id) => String(id || "").replace(/^eng_/, "").slice(0, 6);
const cap = (s) => String(s || "").charAt(0).toUpperCase() + String(s || "").slice(1);

function field(label, control, { req = false } = {}) {
  return el("label", { class: "fld" }, [el("span", { class: req ? "req" : null, text: label }), control]);
}
function select(options, value, attrs = {}) {
  const node = el("select", attrs, options.map((o) => {
    const [v, text] = Array.isArray(o) ? o : [o, o];
    return el("option", { value: v, text });
  }));
  node.value = value ?? "";
  return node;
}

/* --------------------------------------------------------------------- tab */

export async function renderEngagements(view) {
  injectStyles();

  const ui = {
    statuses: new Set(),      // empty = all live statuses
    category: "",
    archived: false,
    q: "",
    rows: [],
    expanded: new Set(),
    details: new Map(),       // id -> detail payload
    workspace: null,          // {id, name} when the workspace module has one active
    allWorkspaces: false,
    alive: true,
  };

  /* Every call goes through here so the workspace header is applied once. */
  const call = (path, opts = {}) => {
    const headers = { ...(opts.headers || {}) };
    if (ui.workspace && !ui.allWorkspaces) headers["X-Workspace-Id"] = ui.workspace.id;
    return api(path, { ...opts, headers });
  };
  const post = (p, body) => call(p, { method: "POST", body: body ?? {} });
  const patch = (p, body) => call(p, { method: "PATCH", body });
  const del = (p) => call(p, { method: "DELETE" });

  /* ---- static frame ---- */
  const summary = el("div", { class: "eng-summary", "aria-live": "polite" });
  const chipHost = el("div", { class: "chip-set", role: "group", "aria-label": "Filter by status" });
  const wsHost = el("span");
  const catSel = select([["", "All categories"], ...CATEGORIES.map((c) => [c, cap(c)])], "",
    { "aria-label": "Filter by category" });
  const search = el("input", { type: "search", placeholder: "Search name, id, tag…", "aria-label": "Search engagements" });
  const segCurrent = el("button", { type: "button", text: "Current", "aria-pressed": "true" });
  const segArchived = el("button", { type: "button", text: "Archived", "aria-pressed": "false" });
  const tableHost = el("div", { class: "eng-tablewrap" }, el("div", { class: "empty", text: "loading…" }));

  view.append(
    el("div", { class: "page-head" }, [
      el("div", {}, [
        el("h1", { text: "Engagements" }),
        el("span", { class: "sub", text: "pentest and VDP efforts, their goals and progress" }),
      ]),
      el("button", { class: "btn btn-primary", type: "button", text: "New engagement", onclick: () => openModal() }),
    ]),
    summary,
    el("div", { class: "panel" }, [
      el("div", { class: "eng-toolbar" }, [
        el("div", { class: "eng-seg", role: "group", "aria-label": "Current or archived" }, [segCurrent, segArchived]),
        chipHost, catSel, wsHost, el("span", { class: "eng-spacer" }), search,
      ]),
      tableHost,
    ]),
  );

  for (const s of STATUS_CHIPS) {
    const chip = el("button", { type: "button", class: "chip", text: cap(s), "aria-pressed": "false" });
    chip.addEventListener("click", () => {
      ui.statuses.has(s) ? ui.statuses.delete(s) : ui.statuses.add(s);
      chip.classList.toggle("on", ui.statuses.has(s));
      chip.setAttribute("aria-pressed", String(ui.statuses.has(s)));
      drawTable();
    });
    chipHost.append(chip);
  }
  const setArchived = (on) => {
    ui.archived = on;
    segCurrent.setAttribute("aria-pressed", String(!on));
    segArchived.setAttribute("aria-pressed", String(on));
    chipHost.style.display = on ? "none" : "";   // status chips only make sense for live work
    reload();
  };
  segCurrent.addEventListener("click", () => setArchived(false));
  segArchived.addEventListener("click", () => setArchived(true));
  catSel.addEventListener("change", () => { ui.category = catSel.value; reload(); });
  search.addEventListener("input", () => { ui.q = search.value.trim().toLowerCase(); drawTable(); });

  /* ---- workspace (optional module) ---- */
  async function loadWorkspace() {
    try {
      const ws = await api("/api/workspaces/current");
      ui.workspace = ws && ws.id ? { id: ws.id, name: ws.name || ws.id } : null;
    } catch { ui.workspace = null; }      // module not loaded: no header, no chip
    clear(wsHost);
    if (!ui.workspace) return;
    const chip = el("button", { type: "button", class: "chip on", "aria-pressed": "true",
      title: "Showing only this workspace's engagements. Click to show all workspaces.",
      text: `Workspace: ${ui.workspace.name}` });
    chip.addEventListener("click", () => {
      ui.allWorkspaces = !ui.allWorkspaces;
      chip.classList.toggle("on", !ui.allWorkspaces);
      chip.setAttribute("aria-pressed", String(!ui.allWorkspaces));
      reload();
    });
    wsHost.append(chip);
  }

  /* ---- data ---- */
  async function reload({ quiet = false } = {}) {
    const qs = new URLSearchParams();
    if (ui.archived) qs.set("archived", "true");
    if (ui.category) qs.set("category", ui.category);
    try {
      const [rows, stats, aiActive] = await Promise.all([
        call(`${BASE}?${qs}`),
        call(`${BASE}/stats`).catch(() => null),
        api("/api/ai_runner/active").catch(() => null),   // AI RUNNER (additive): active runs
      ]);
      if (!ui.alive) return;
      // AI RUNNER (additive): map engagement_id -> active run id, for the row buttons
      ui.aiActive = new Map(((aiActive && aiActive.active) || []).map((r) => [r.engagement_id, r.id]));
      ui.rows = Array.isArray(rows) ? rows : [];
      drawSummary(stats);
      // refresh the detail of anything that is open
      await Promise.all([...ui.expanded].map((id) => loadDetail(id, { draw: false })));
      drawTable();
    } catch (e) {
      if (!ui.alive || quiet) return;
      clear(tableHost).append(el("div", {
        class: "notice " + (isModuleMissing(e) ? "notice-warn" : "notice-err"),
        text: isModuleMissing(e) ? "engagements module not loaded yet" : "failed to load engagements: " + errText(e),
      }));
    }
  }

  async function loadDetail(id, { draw = true } = {}) {
    try {
      ui.details.set(id, await call(`${BASE}/${encodeURIComponent(id)}`));
    } catch (e) {
      ui.details.delete(id);
      ui.expanded.delete(id);
      if (!e.notFound) toast("Could not load engagement: " + errText(e), "err");
    }
    if (draw) drawTable();
  }

  /* Apply a server response that carries the updated engagement detail. */
  function absorb(detail) {
    if (!detail || !detail.id) return;
    ui.details.set(detail.id, detail);
    const i = ui.rows.findIndex((r) => r.id === detail.id);
    if (i >= 0) ui.rows[i] = detail;
  }

  async function act(fn, okMsg) {
    try {
      const r = await fn();
      absorb(r && r.engagement ? r.engagement : r);
      if (okMsg) toast(okMsg, "ok", 1800);
      await reload({ quiet: true });
      return r;
    } catch (e) {
      toast(errText(e), "err");
      return null;
    }
  }

  /* ---- summary strip ---- */
  function drawSummary(stats) {
    clear(summary);
    if (!stats) return;
    const item = (n, label, warn) => el("span", { class: warn ? "eng-warn" : null }, [el("b", { text: String(n) }), label]);
    const s = stats.by_status || {};
    summary.append(
      item(s.running || 0, "running"),
      item(s.paused || 0, "paused"),
      item(s.draft || 0, "draft"),
      item(s.completed || 0, "completed"),
      item(stats.overdue_count || 0, "overdue", (stats.overdue_count || 0) > 0),
    );
  }

  /* ---- table ---- */
  function visibleRows() {
    return ui.rows.filter((r) => {
      if (!ui.archived && ui.statuses.size && !ui.statuses.has(r.status)) return false;
      if (!ui.q) return true;
      const hay = [r.id, r.name, r.description, r.category, r.scope_ref, ...(r.tags || []), ...(r.assignees || [])]
        .join(" ").toLowerCase();
      return hay.includes(ui.q);
    });
  }

  function drawTable() {
    if (!ui.alive) return;
    // Don't yank the DOM out from under someone typing in an inline form.
    const active = document.activeElement;
    const typing = active && tableHost.contains(active) && /^(INPUT|TEXTAREA|SELECT)$/.test(active.tagName)
      && active.type !== "checkbox";
    if (typing && drawTable._defer !== false) { drawTable._pending = true; return; }
    drawTable._pending = false;

    clear(tableHost);
    const rows = visibleRows();
    if (!rows.length) {
      const filtered = ui.rows.length > 0;
      tableHost.append(el("div", { class: "empty", text:
        filtered ? "No engagements match these filters."
        : ui.archived ? "Nothing archived."
        : "No engagements yet. Create one to start tracking goals." }));
      return;
    }
    const body = el("tbody");
    for (const r of rows) {
      body.append(rowFor(r));
      if (ui.expanded.has(r.id)) body.append(detailRowFor(r));
    }
    tableHost.append(el("table", { class: "tbl eng-table" }, [
      el("thead", {}, el("tr", {}, ["", "ID", "Name", "Category", "Status", "Goals", "Last activity", "Scope", ""]
        .map((h) => el("th", { text: h })))),
      body,
    ]));
  }
  tableHost.addEventListener("focusout", () => {
    setTimeout(() => { if (drawTable._pending) drawTable(); }, 0);
  });
  const forceDraw = () => { drawTable._defer = false; try { drawTable(); } finally { drawTable._defer = true; } };

  function progressCell(p) {
    const pct = Math.round((p?.fraction || 0) * 100);
    return el("div", { class: "eng-prog", title: `${pct}% of goals complete` }, [
      el("span", { class: "eng-prog-label", text: p?.total ? p.label : "-" }),
      el("div", { class: "eng-bar" + (pct >= 100 ? " full" : ""), role: "progressbar",
        "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(pct) },
        el("i", { style: `width:${pct}%` })),
    ]);
  }

  function statusButtons(r, { small = true } = {}) {
    const cls = "btn" + (small ? " btn-sm" : "");
    const set = (status, msg) => () => act(() => post(`${BASE}/${r.id}/status`, { status }), msg);
    const b = (text, status, msg, extra = "") =>
      el("button", { class: `${cls} ${extra}`, type: "button", text, onclick: set(status, msg) });
    switch (r.status) {
      case "draft":     return [b("Start", "running", "Engagement started")];
      case "running":   return [b("Pause", "paused", "Paused"), b("Complete", "completed", "Marked completed")];
      case "paused":    return [b("Resume", "running", "Resumed"), b("Complete", "completed", "Marked completed")];
      case "completed": return [b("Reopen", "running", "Reopened")];
      case "archived":  return [b("Restore", r.previous_status || "draft", "Restored")];
      default:          return [];
    }
  }

  /* ===== AI RUNNER (additive): per-row AI Compose / Start / Stop buttons =====
     Minimal, self-contained: uses window.prompt/confirm to avoid new modal code.
     Posts to /api/engagements/{id}/ai_compose, /run_ai, /stop_ai and navigates
     to the AI Runner tab (#ai_runner?run=...) to monitor. */
  function aiButtons(r) {
    const activeRunId = (ui.aiActive || new Map()).get(r.id);
    if (activeRunId) {
      return [
        el("button", { class: "btn btn-sm", style: "background:#a33", type: "button", text: "■ Stop AI",
          title: "Stop the active AI run",
          onclick: () => act(() => post(`${BASE}/${r.id}/stop_ai`), "AI run stopped") }),
        el("button", { class: "btn btn-sm btn-ghost", type: "button", text: "View run",
          onclick: () => { location.hash = `#ai_runner?run=${encodeURIComponent(activeRunId)}`; } }),
      ];
    }
    const compose = el("button", { class: "btn btn-sm btn-ghost", type: "button", text: "🤖 AI Compose",
      title: "Let the LLM draft goals from a description",
      onclick: async () => {
        const desc = window.prompt(`Describe the engagement for "${r.name}":`, r.description || "");
        if (desc == null) return;
        try {
          const draft = await post(`${BASE}/${r.id}/ai_compose`, { description: desc, dry_run: true });
          const g = (draft.draft?.goals || []);
          const preview = `${draft.draft?.name}\n${g.length} goal(s):\n` +
            g.map((x) => ` • ${x.title}`).join("\n");
          if (window.confirm(preview + "\n\nAdd these goals to the engagement?")) {
            await post(`${BASE}/${r.id}/ai_compose`, { description: desc, dry_run: false });
            toast("Composed goals added", "ok");
            reload();
          }
        } catch (e) { toast("Compose failed: " + errText(e), "err"); }
      } });
    const start = el("button", { class: "btn btn-sm", type: "button", text: "▶ Start with AI",
      title: "Run the engagement autonomously with the AI runner",
      onclick: async () => {
        const mode = window.prompt(
          "Mode: plan_only | approve_each | autonomous_with_marks | autonomous", "approve_each");
        if (!mode) return;
        try {
          const res = await post(`${BASE}/${r.id}/run_ai`, { mode: mode.trim(), pause_on_critical: true });
          toast("AI run started (" + res.mode + ")", "ok");
          location.hash = `#ai_runner?run=${encodeURIComponent(res.run_id)}`;
        } catch (e) {
          if (e.status === 409) { toast("A run is already active", "info"); location.hash = "#ai_runner"; }
          else toast("Start failed: " + errText(e), "err");
        }
      } });
    return [compose, start];
  }

  function rowFor(r) {
    const open = ui.expanded.has(r.id);
    const p = r.progress || {};
    const toggle = el("button", { class: "btn btn-sm btn-ghost eng-toggle", type: "button",
      "aria-expanded": String(open), "aria-label": `${open ? "Collapse" : "Expand"} ${r.name}`,
      text: open ? "▾" : "▸" });
    toggle.addEventListener("click", async () => {
      if (ui.expanded.has(r.id)) { ui.expanded.delete(r.id); forceDraw(); return; }
      ui.expanded.add(r.id);
      forceDraw();
      await loadDetail(r.id);
    });
    const idBtn = el("button", { class: "eng-id", type: "button", title: `${r.id}, click to copy`, text: shortId(r.id) });
    idBtn.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(r.id); toast("Copied " + r.id, "ok", 1500); }
      catch { toast(r.id, "info"); }
    });
    const actions = [...statusButtons(r)];
    if (r.status !== "archived") {
      actions.push(...aiButtons(r));   // AI RUNNER (additive): compose / start / stop
      actions.push(el("button", { class: "btn btn-sm btn-ghost", type: "button", text: "Archive",
        onclick: () => act(() => post(`${BASE}/${r.id}/status`, { status: "archived" }),
          "Archived. Find it under Archived.") }));
    }
    return el("tr", {}, [
      el("td", {}, toggle),
      el("td", {}, idBtn),
      el("td", {}, [
        el("span", { class: "eng-name", text: r.name }),
        p.overdue ? el("span", { class: "eng-overdue", title: `Deadline was ${r.end_date}`, text: "overdue" }) : null,
        r.description ? el("div", { class: "eng-name-sub", text: r.description }) : null,
      ]),
      el("td", {}, el("span", { class: "tag", text: r.category })),
      el("td", {}, el("span", { class: `pill pill-${STATUS_PILL[r.status] || "muted"}` }, [
        el("span", { class: "dot" }), el("span", { class: "pill-txt", text: r.status })])),
      el("td", {}, progressCell(p)),
      el("td", { class: "small muted", title: fmtTime(p.last_activity) }, [
        ago(p.last_activity),
        p.activity ? el("div", { class: "small", text: `${p.activity} linked in 24h` }) : null,
      ]),
      el("td", {}, r.scope_ref
        ? el("span", { class: "tag eng-scope", title: r.scope_ref, text: r.scope_ref.split("/").pop() })
        : el("span", { class: "muted small", text: "none" })),
      el("td", {}, el("div", { class: "eng-actions" }, actions)),
    ]);
  }

  /* ---- expanded detail ---- */
  function detailRowFor(r) {
    const d = ui.details.get(r.id);
    const cell = el("td", { colspan: "9" });
    if (!d) { cell.append(el("span", { class: "muted small" }, [el("span", { class: "spin" }), " loading…"])); }
    else cell.append(detailView(d));
    return el("tr", { class: "eng-detail-row" }, cell);
  }

  function detailView(d) {
    const byGoal = new Map((d.progress?.by_goal || []).map((g) => [g.id, g]));
    const jobs = new Map((d.linked_jobs || []).map((j) => [j.id, j]));
    const findings = new Map((d.linked_findings || []).map((f) => [f.id, f]));

    const goals = el("ul", { class: "eng-goals" },
      (d.goals || []).map((g) => goalItem(d, g, byGoal.get(g.id) || {}, jobs, findings)));

    const main = el("div", {}, [
      d.description ? el("p", { class: "eng-desc", text: d.description }) : null,
      el("h3", { class: "eng-h", text: `Goals (${d.progress?.label || "0/0"})` }),
      (d.goals || []).length ? goals : el("div", { class: "muted small", style: "margin-bottom:10px", text: "No goals yet. Add the first one below." }),
      addGoalForm(d),
    ]);

    /* side: facts, scope, notes */
    const scope = d.scope;
    const loadBtn = el("button", { class: "btn btn-sm", type: "button", text: "Load scope",
      disabled: !scope || !scope.exists ? "" : null,
      title: !scope ? "This engagement has no scope file" : scope.exists ? "Make this the suite's current scope" : `Cannot load: ${scope.error}` });
    loadBtn.addEventListener("click", async () => {
      loadBtn.disabled = true;
      try {
        const res = await post(`${BASE}/${d.id}/load_scope`);
        const sc = res.scope || {};
        toast(`Scope loaded: ${sc.owner || d.scope_ref} (${(sc.hosts || []).length} hosts)`, "ok");
        refreshHealth();
      } catch (e) { toast("Load scope failed: " + errText(e), "err"); }
      loadBtn.disabled = false;
    });

    const notes = el("textarea", { placeholder: "Notes…", "aria-label": "Engagement notes" });
    notes.value = d.notes || "";
    notes.addEventListener("blur", async () => {
      if (notes.value === (d.notes || "")) return;
      try { absorb(await patch(`${BASE}/${d.id}`, { notes: notes.value })); toast("Notes saved", "ok", 1500); }
      catch (e) { toast("Save failed: " + errText(e), "err"); }
    });

    const fact = (k, v) => v ? [el("dt", { text: k }), el("dd", {}, v)] : [];
    const side = el("div", { class: "eng-side" }, [
      el("dl", {}, [
        ...fact("ID", el("span", { class: "mono small", text: d.id })),
        ...fact("Scope", scope
          ? el("span", { class: "tag eng-scope" + (scope.exists ? "" : " missing"), title: scope.exists ? d.scope_ref : scope.error, text: d.scope_ref })
          : el("span", { class: "muted", text: "none" })),
        ...fact("Started", d.start_date),
        ...fact("Deadline", d.end_date ? el("span", {}, [d.end_date,
          d.progress?.overdue ? el("span", { class: "eng-overdue", text: "overdue" }) : null]) : null),
        ...fact("Assignees", (d.assignees || []).join(", ")),
        ...fact("Tags", (d.tags || []).length ? el("span", {}, d.tags.map((t) => el("span", { class: "tag", style: "margin-right:4px", text: t }))) : null),
        ...fact("Workspace", d.workspace_id ? el("span", { class: "mono small", text: d.workspace_id }) : null),
        ...fact("Created", fmtTime(d.created_at)),
      ]),
      el("div", { class: "btn-row", style: "margin-bottom:14px" }, [loadBtn, ...statusButtons(d)]),
      el("h3", { class: "eng-h", text: "Notes" }),
      notes,
    ]);

    return el("div", { class: "eng-detail" }, [main, side]);
  }

  function goalItem(d, g, prog, jobs, findings) {
    const url = `${BASE}/${d.id}/goals/${g.id}`;
    const byCount = !g.done && prog.done;           // reached its count without being ticked
    const box = el("input", { type: "checkbox", "aria-label": `Mark "${g.title}" done`,
      title: byCount ? "Reached its count target" : null });
    box.checked = !!(g.done || prog.done);
    box.disabled = !!byCount;
    box.addEventListener("change", () => act(() => patch(url, { done: box.checked })));

    const peek = el("div", { class: "eng-peek" });
    const meta = el("div", { class: "eng-goal-meta" }, [
      el("span", { class: "tag", text: KIND_LABEL[g.kind] || g.kind }),
      g.tool ? el("span", { class: "tag", title: "Tool to run for this goal", text: g.tool }) : null,
      g.required_count ? el("span", { class: "mono", text: `${Math.min(prog.count ?? 0, g.required_count)}/${g.required_count}` }) : null,
      g.target ? el("span", { class: "mono", text: g.target }) : null,
      ...(g.linked_job_ids || []).map((id) => linkChip("job", id, jobs.get(id), url, peek)),
      ...(g.linked_finding_ids || []).map((id) => linkChip("finding", id, findings.get(id), url, peek)),
    ]);
    if (g.note) meta.append(el("span", { text: `- ${g.note}` }));

    /* attach form, revealed on demand */
    const attachRow = el("div", { class: "eng-inline", style: "display:none" });
    const kindSel = select([["job_id", "job"], ["finding_id", "finding"]], g.kind === "finding_count" ? "finding_id" : "job_id",
      { "aria-label": "What to attach" });
    const idIn = el("input", { type: "text", class: "mono", placeholder: "id to attach", "aria-label": "Id to attach" });
    const doAttach = async () => {
      const v = idIn.value.trim();
      if (!v) { idIn.focus(); return; }
      idIn.blur();
      await act(() => post(`${url}/attach`, { [kindSel.value]: v }), "Attached");
    };
    idIn.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); doAttach(); } });
    attachRow.append(kindSel, idIn, el("button", { class: "btn btn-sm", type: "button", text: "Attach", onclick: doAttach }));

    const head = el("div", { class: "eng-goal-head" }, [
      box,
      el("span", { class: "eng-goal-title", text: g.title }),
      el("button", { class: "eng-mini", type: "button", text: "attach", onclick: () => {
        const show = attachRow.style.display === "none";
        attachRow.style.display = show ? "" : "none";
        if (show) idIn.focus();
      } }),
      el("button", { class: "eng-mini danger", type: "button", text: "remove", "aria-label": `Remove goal "${g.title}"`,
        onclick: () => { if (confirm(`Remove the goal "${g.title}"?`)) act(() => del(url), "Goal removed"); } }),
    ]);
    return el("li", { class: "eng-goal" + (box.checked ? " done" : "") }, [head, meta, attachRow, peek]);
  }

  /* A linked job / finding: click the id to peek at the real record. */
  function linkChip(kind, id, rec, goalUrl, peek) {
    const resolved = !!(rec && rec.resolved);
    const label = kind === "job"
      ? `job ${String(id).slice(0, 8)}${resolved && rec.status ? " · " + rec.status : ""}`
      : `finding ${String(id).slice(0, 8)}${resolved && rec.severity ? " · " + rec.severity : ""}`;
    const open = el("button", { class: "eng-link-open", type: "button", text: label,
      title: resolved ? (rec.title || rec.name || id) : `${id}, not found in the ${kind === "job" ? "job registry" : "findings store"}` });
    open.addEventListener("click", async () => {
      if (peek.dataset.open === `${kind}:${id}`) { clear(peek); peek.dataset.open = ""; return; }
      peek.dataset.open = `${kind}:${id}`;
      clear(peek).append(el("span", { class: "muted small" }, [el("span", { class: "spin" }), " loading…"]));
      let full = null;
      try { full = await api(kind === "job" ? `/api/jobs/${encodeURIComponent(id)}` : `/api/reports/${encodeURIComponent(id)}`); }
      catch { full = resolved ? rec : null; }   // live registry forgot it; show what the engagement resolved
      if (peek.dataset.open !== `${kind}:${id}`) return;
      clear(peek);
      if (!full) {
        peek.append(el("div", { class: "notice notice-warn", text:
          `No ${kind} with id ${id} was found. It may not have been recorded yet.` }));
        return;
      }
      if (kind === "finding") {
        peek.append(el("div", { class: "row-between", style: "margin-bottom:6px" }, [
          el("span", {}, [
            el("span", { class: sevClass(full.severity), text: full.severity || "info", style: "margin-right:6px" }),
            el("span", { text: full.title || "finding" }),
            el("span", { class: "mono small muted", style: "margin-left:8px", text: full.target || "" }),
          ]),
          el("a", { class: "small", href: "#reports", text: "Open Reports" }),
        ]));
      }
      const shown = { ...full };
      delete shown.goal_ids; delete shown.resolved;
      peek.append(el("pre", { class: "pre-panel", text: JSON.stringify(shown, null, 2) }));
    });
    const x = el("button", { class: "eng-link-x", type: "button", text: "×", "aria-label": `Detach ${kind} ${id}`, title: "Detach" });
    x.addEventListener("click", () =>
      act(() => post(`${goalUrl}/detach`, { [kind === "job" ? "job_id" : "finding_id"]: id }), "Detached"));
    return el("span", { class: "eng-link" + (resolved ? "" : " unresolved") }, [open, x]);
  }

  function addGoalForm(d) {
    const title = el("input", { type: "text", placeholder: "Add a goal, e.g. Enumerate all public subdomains", "aria-label": "New goal title" });
    const kind = select(GOAL_KINDS.map((k) => [k, KIND_LABEL[k]]), "manual", { "aria-label": "Goal kind" });
    const tool = el("input", { type: "text", placeholder: "tool (optional)", "aria-label": "Tool to run", style: "flex:0 1 130px;min-width:100px" });
    const count = el("input", { type: "number", min: "1", placeholder: "count", "aria-label": "Required count", title: "Optional: how many jobs/findings complete this goal" });
    const submit = async () => {
      const t = title.value.trim();
      if (!t) { title.focus(); return; }
      const body = { title: t, kind: kind.value, tool: tool.value.trim() };
      if (count.value) body.required_count = Number(count.value);
      title.blur();
      const r = await act(() => post(`${BASE}/${d.id}/goals`, body), "Goal added");
      if (!r) title.value = t;
    };
    title.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); submit(); } });
    return el("div", { class: "eng-inline eng-addgoal" }, [
      title, kind, tool, count,
      el("button", { class: "btn btn-sm", type: "button", text: "Add goal", onclick: submit }),
    ]);
  }

  /* ---- new engagement dialog ---- */
  let modal = null;
  function closeModal() {
    if (!modal) return;
    modal.back.remove();
    document.removeEventListener("keydown", modal.onKey);
    const opener = modal.opener;
    modal = null;
    if (opener && opener.focus) opener.focus();
  }

  async function openModal() {
    if (modal) return;
    const name = el("input", { type: "text", maxlength: "200", placeholder: "NRK external attack surface" });
    const desc = el("textarea", { placeholder: "What this engagement covers and why." });
    const category = select(CATEGORIES.map((c) => [c, cap(c)]), "general");
    const endDate = el("input", { type: "text", class: "mono", placeholder: "YYYY-MM-DD", inputmode: "numeric", autocomplete: "off" });
    const scopeSel = select([["", "No scope file"], ["__custom", "Enter a path…"]], "");
    const scopePath = el("input", { type: "text", class: "mono", placeholder: "nrk.json (relative to the scope directory)", style: "display:none;margin-top:6px", "aria-label": "Scope file path" });
    scopeSel.addEventListener("change", () => {
      scopePath.style.display = scopeSel.value === "__custom" ? "" : "none";
      if (scopeSel.value === "__custom") scopePath.focus();
    });
    let categoryTouched = false;
    category.addEventListener("change", () => { categoryTouched = true; });

    /* goals editor */
    let goals = [];          // [{title, kind, tool, required_count}]
    let goalsEdited = false; // true once the user has typed their own
    const goalsHost = el("div", { class: "eng-modal-goals" });
    const drawGoals = () => {
      clear(goalsHost);
      if (!goals.length) goalsHost.append(el("div", { class: "muted small", text: "No goals yet. Pick a template or add your own." }));
      goals.forEach((g, i) => {
        const t = el("input", { type: "text", "aria-label": `Goal ${i + 1} title` });
        t.value = g.title;
        t.addEventListener("input", () => { g.title = t.value; goalsEdited = true; });
        const k = select(GOAL_KINDS.map((x) => [x, KIND_LABEL[x]]), g.kind, { "aria-label": `Goal ${i + 1} kind` });
        k.addEventListener("change", () => { g.kind = k.value; goalsEdited = true; });
        const c = el("input", { type: "number", min: "1", placeholder: "count", "aria-label": `Goal ${i + 1} required count` });
        c.value = g.required_count ?? "";
        c.addEventListener("input", () => { g.required_count = c.value ? Number(c.value) : null; goalsEdited = true; });
        goalsHost.append(el("div", { class: "eng-modal-goal" }, [t, k, c,
          el("button", { class: "btn btn-sm btn-ghost", type: "button", text: "×", "aria-label": `Remove goal ${i + 1}`,
            onclick: () => { goals.splice(i, 1); drawGoals(); } })]));
      });
    };
    const applyPreset = (p) => {
      const fresh = p.goals.map((g) => ({ required_count: null, tool: "", ...g }));
      // Replace an untouched template; add to goals the user wrote themselves.
      goals = goalsEdited ? goals.filter((g) => g.title.trim()).concat(fresh) : fresh;
      if (!categoryTouched) category.value = p.category;
      drawGoals();
    };
    drawGoals();

    const err = el("div", { class: "eng-err", role: "alert" });
    const createBtn = el("button", { class: "btn btn-primary", type: "submit", text: "Create engagement" });
    const form = el("form", { class: "eng-modal", role: "dialog", "aria-modal": "true", "aria-labelledby": "eng-modal-title", novalidate: "" }, [
      el("h2", { id: "eng-modal-title", text: "New engagement" }),
      el("div", { class: "form-grid" }, [
        field("Name", name, { req: true }),
        field("Description", desc),
        el("div", { class: "form-row" }, [field("Category", category), field("Deadline (optional)", endDate)]),
        el("label", { class: "fld" }, [el("span", { text: "Scope file" }), scopeSel, scopePath]),
      ]),
      el("h3", { class: "eng-h", text: "Goals" }),
      el("div", { class: "btn-row" }, [
        ...PRESETS.map((p) => el("button", { class: "btn btn-sm", type: "button",
          title: p.goals.map((g) => "• " + g.title).join("\n"),
          text: `${p.name} (${p.goals.length})`, onclick: () => applyPreset(p) })),
      ]),
      goalsHost,
      el("button", { class: "btn btn-sm btn-ghost", type: "button", text: "+ Add goal", onclick: () => {
        goals.push({ title: "", kind: "manual", tool: "", required_count: null });
        goalsEdited = true;
        drawGoals();
        goalsHost.querySelector(".eng-modal-goal:last-child input")?.focus();
      } }),
      err,
      el("div", { class: "eng-modal-foot" }, [
        el("button", { class: "btn", type: "button", text: "Cancel", onclick: closeModal }),
        createBtn,
      ]),
    ]);

    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      err.textContent = "";
      if (!name.value.trim()) { err.textContent = "Give the engagement a name."; name.focus(); return; }
      if (endDate.value.trim() && !/^\d{4}-\d{2}-\d{2}$/.test(endDate.value.trim())) {
        err.textContent = "Write the deadline as YYYY-MM-DD."; endDate.focus(); return;
      }
      const scopeRef = scopeSel.value === "__custom" ? scopePath.value.trim() : scopeSel.value;
      const body = {
        name: name.value.trim(), description: desc.value.trim(), category: category.value,
        scope_ref: scopeRef || null, end_date: endDate.value.trim() || null,
        goals: goals.filter((g) => g.title.trim()).map((g) => ({
          title: g.title.trim(), kind: g.kind, tool: g.tool || "",
          ...(g.required_count ? { required_count: g.required_count } : {}),
        })),
      };
      createBtn.disabled = true;
      try {
        const created = await post(BASE, body);
        closeModal();
        toast(`Created "${created.name}"`, "ok");
        if (ui.archived) setArchived(false);     // the new one is a draft, show it
        ui.expanded.add(created.id);
        ui.details.set(created.id, created);
        await reload();
      } catch (e) {
        err.textContent = "Could not create the engagement: " + errText(e);
        createBtn.disabled = false;
      }
    });

    const back = el("div", { class: "eng-modal-back" }, form);
    back.addEventListener("mousedown", (e) => { if (e.target === back) closeModal(); });
    const onKey = (e) => { if (e.key === "Escape") closeModal(); };
    document.addEventListener("keydown", onKey);
    modal = { back, onKey, opener: document.activeElement };
    document.body.append(back);
    name.focus();

    /* scope files for the picker (optional helper endpoint) */
    try {
      const r = await call(`${BASE}/scope_files`);
      const custom = scopeSel.querySelector('option[value="__custom"]');
      for (const f of r.files || []) {
        if (f.name === "current.json") continue;   // the live scope, not a reusable file
        const info = f.valid ? `${f.owner || "no owner"}, ${f.hosts} hosts` : "not a scope file";
        scopeSel.insertBefore(el("option", { value: f.ref, text: `${f.name} (${info})`, disabled: f.valid ? null : "" }), custom);
      }
    } catch { /* picker falls back to "Enter a path…" */ }
  }

  /* ---- boot ---- */
  await loadWorkspace();
  await reload();
  const timer = setInterval(() => { if (!modal && !document.hidden) reload({ quiet: true }); }, 20000);

  return () => {           // cleanup on tab switch
    ui.alive = false;
    clearInterval(timer);
    closeModal();
  };
}

export default renderEngagements;
