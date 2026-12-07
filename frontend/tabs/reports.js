/* Reports tab, all findings grouped by target, a "Marked for deeper testing"
   section at the top with editable notes (PATCH on blur), and export.

   AI Deep Dive additions (additive, prefixed .dd-*):
     - a checkbox column on the findings table with select-all / clear
     - a floating action bar when >=1 finding is selected
     - a slide-in Deep Dive results drawer (prioritization, attack chains,
       follow-ups, mark candidates, likely false positives)
     - a "AI recommendations" button in the top bar
   All of this is analysis-only: the backend never auto-marks or auto-scans.
   Marks are created only when the operator clicks "Apply selected". */

import { apiGet, apiPost, apiPatch, el, clear, state, toast, sevClass, isModuleMissing, API_BASE } from "/app.js";

/* selection + last analysis live for the lifetime of the rendered tab */
const _selected = new Set();
let _findingsById = {};
let _lastAnalysis = null;

export async function renderReports(view) {
  ensureDeepDiveStyles();
  _selected.clear();
  _findingsById = {};
  _lastAnalysis = null;

  view.append(el("div", { class: "page-head" }, [
    el("h1", { text: "Reports" }),
    el("div", { class: "btn-row" }, [
      el("button", { class: "btn btn-sm dd-reco-btn", onclick: openRecommendations,
        text: "🔮 AI recommendations" }),
      el("span", { class: "muted small", style: "align-self:center;margin-right:4px", text: "export:" }),
      el("a", { class: "btn btn-sm", href: API_BASE + "/api/reports/export?format=html", target: "_blank", text: "HTML" }),
      el("a", { class: "btn btn-sm", href: API_BASE + "/api/reports/export?format=json", target: "_blank", text: "JSON" }),
      el("a", { class: "btn btn-sm", href: API_BASE + "/api/reports/export?format=markdown", target: "_blank", text: "Markdown" }),
    ]),
  ]));

  view.append(el("div", { class: "panel" }, [
    el("h2", { text: "Marked for deeper testing" }),
    el("div", { class: "panel-sub", text: "items you flagged, notes save automatically on blur" }),
    el("div", { id: "marked-host", class: "stack" }, el("div", { class: "empty", text: "loading…" })),
  ]));

  view.append(el("div", { class: "panel" }, [
    el("div", { class: "row-between", style: "align-items:center" }, [
      el("h2", { text: "All findings" }),
      el("div", { class: "btn-row" }, [
        el("button", { class: "btn btn-sm", onclick: () => toggleAll(true), text: "select all" }),
        el("button", { class: "btn btn-sm", onclick: () => toggleAll(false), text: "clear" }),
      ]),
    ]),
    el("div", { id: "findings-host" }, el("div", { class: "empty", text: "loading…" })),
  ]));

  // floating action bar + drawer (hidden until used)
  view.append(buildActionBar());
  view.append(buildDrawer());

  await Promise.all([loadMarked(), loadFindings()]);
}

/* ------------------------------------------------------------- marked items */
async function loadMarked() {
  const host = document.getElementById("marked-host");
  clear(host);
  let items = [];
  try {
    const r = await apiGet("/api/reports/marked");
    items = Array.isArray(r) ? r : (r.marked || r.items || []);
    state.marked = items;
  } catch (e) {
    host.append(el("div", {
      class: "notice " + (isModuleMissing(e) ? "notice-warn" : "notice-err"),
      text: isModuleMissing(e) ? "reports module not loaded yet" : "failed to load marked items: " + e.message,
    }));
    return;
  }
  if (!items.length) { host.append(el("div", { class: "empty", text: "nothing marked yet" })); return; }

  for (const m of items) {
    const sev = (m.severity || "info").toLowerCase();
    const note = el("textarea", { class: "mono", rows: "2",
      placeholder: "Notes / plan for deeper testing…", value: m.note || m.plan || "" });
    note.addEventListener("blur", async () => {
      try {
        await apiPatch(`/api/reports/mark/${encodeURIComponent(m.id)}`, { note: note.value });
        toast("Note saved", "ok", 1600);
      } catch (e) { toast("Save failed: " + e.message, "err"); }
    });
    host.append(el("div", { class: "marked-item" }, [
      el("div", { class: "row-between" }, [
        el("div", {}, [
          m.severity ? el("span", { class: sevClass(sev), text: sev, style: "margin-right:6px" }) : null,
          el("span", { class: "mono", text: m.target || m.kind || "item" }),
        ]),
        el("span", { class: "tag", text: m.source || m.kind || "mark" }),
      ]),
      m.title ? el("div", { class: "small dim", text: m.title }) : null,
      note,
    ]));
  }
}

/* --------------------------------------------------------- all findings */
async function loadFindings() {
  const host = document.getElementById("findings-host");
  clear(host);
  let findings = [];
  try {
    const r = await apiGet("/api/reports");
    if (Array.isArray(r)) findings = r;
    else if (r.findings) findings = r.findings;
    else if (r.by_target) findings = Object.entries(r.by_target).flatMap(([t, fs]) =>
      fs.map((f) => ({ ...f, target: f.target || t })));
  } catch (e) {
    host.append(el("div", {
      class: "notice " + (isModuleMissing(e) ? "notice-warn" : "notice-err"),
      text: isModuleMissing(e) ? "reports module not loaded yet" : "failed to load findings: " + e.message,
    }));
    return;
  }
  if (!findings.length) { host.append(el("div", { class: "empty", text: "no findings recorded" })); return; }

  // index by id so the action bar / drawer can look findings up
  for (const f of findings) { if (f.id) _findingsById[f.id] = f; }

  // group by target
  const groups = {};
  for (const f of findings) {
    const t = f.target || f.host || f.url || "(untargeted)";
    (groups[t] = groups[t] || []).push(f);
  }
  const sevRank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

  for (const [target, fs] of Object.entries(groups)) {
    fs.sort((a, b) => (sevRank[(a.severity || "info").toLowerCase()] ?? 9)
                    - (sevRank[(b.severity || "info").toLowerCase()] ?? 9));
    const rows = fs.map((f) => {
      const sev = (f.severity || "info").toLowerCase();
      const cb = el("input", { type: "checkbox", class: "dd-cb", title: "select for AI Deep Dive" });
      if (f.id) {
        cb.dataset.fid = f.id;
        cb.checked = _selected.has(f.id);
        cb.addEventListener("change", () => {
          if (cb.checked) _selected.add(f.id); else _selected.delete(f.id);
          refreshActionBar();
        });
      } else {
        cb.disabled = true;
      }
      const tr = el("tr", {}, [
        el("td", { class: "dd-cb-cell" }, cb),
        el("td", { class: "small", text: f.source || f.scanner || "-" }),
        el("td", {}, el("span", { class: sevClass(sev), text: sev })),
        el("td", { text: f.title || f.name || "finding" }),
        el("td", { class: "mono small", text: (f.snippet || f.evidence || f.detail || "").toString().slice(0, 140) }),
      ]);
      if (f.id) tr.dataset.fidRow = f.id;
      return tr;
    });
    host.append(el("div", { style: "margin-bottom:16px" }, [
      el("div", { class: "row-between", style: "margin-bottom:6px" }, [
        el("span", { class: "mono", style: "font-weight:600", text: target }),
        el("span", { class: "tag", text: `${fs.length} finding(s)` }),
      ]),
      el("table", { class: "tbl" }, [
        el("thead", {}, el("tr", {}, ["", "source", "severity", "title", "snippet"].map((x) => el("th", { text: x })))),
        el("tbody", {}, rows),
      ]),
    ]));
  }
  refreshActionBar();
}

/* --------------------------------------------------------- selection logic */
function toggleAll(on) {
  document.querySelectorAll("#findings-host .dd-cb").forEach((cb) => {
    if (cb.disabled) return;
    cb.checked = on;
    const fid = cb.dataset.fid;
    if (!fid) return;
    if (on) _selected.add(fid); else _selected.delete(fid);
  });
  refreshActionBar();
}

function syncCheckboxes() {
  document.querySelectorAll("#findings-host .dd-cb").forEach((cb) => {
    if (cb.dataset.fid) cb.checked = _selected.has(cb.dataset.fid);
  });
}

/* --------------------------------------------------------- action bar */
function buildActionBar() {
  const bar = el("div", { id: "dd-actionbar", class: "dd-actionbar", style: "display:none" }, [
    el("span", { id: "dd-count", class: "dd-count", text: "0 selected" }),
    el("button", { class: "btn btn-sm dd-primary", onclick: openDeepDive, text: "🧠 AI Deep Dive" }),
    el("button", { class: "btn btn-sm", onclick: markSelected, text: "✓ Mark selected" }),
    el("button", { class: "btn btn-sm", onclick: () => toggleAll(false), text: "× Clear selection" }),
  ]);
  return bar;
}

function refreshActionBar() {
  const bar = document.getElementById("dd-actionbar");
  if (!bar) return;
  const n = _selected.size;
  bar.style.display = n > 0 ? "flex" : "none";
  const count = document.getElementById("dd-count");
  if (count) count.textContent = `${n} selected`;
}

async function markSelected() {
  const ids = [..._selected];
  if (!ids.length) return;
  let ok = 0;
  for (const fid of ids) {
    try { await apiPost("/api/reports/mark", { finding_id: fid }); ok++; }
    catch (e) { /* keep going */ }
  }
  toast(`Marked ${ok}/${ids.length} finding(s)`, ok ? "ok" : "err");
  await loadMarked();
}

/* --------------------------------------------------------- deep dive drawer */
function buildDrawer() {
  const drawer = el("div", { id: "dd-drawer", class: "dd-drawer", style: "display:none" }, [
    el("div", { class: "dd-drawer-head" }, [
      el("strong", { id: "dd-drawer-title", text: "AI Deep Dive" }),
      el("button", { class: "btn btn-sm", onclick: closeDrawer, text: "×" }),
    ]),
    el("div", { id: "dd-drawer-body", class: "dd-drawer-body" }),
  ]);
  return drawer;
}

function openDrawer(titleText) {
  const drawer = document.getElementById("dd-drawer");
  document.getElementById("dd-drawer-title").textContent = titleText || "AI Deep Dive";
  drawer.style.display = "flex";
}
function closeDrawer() {
  const drawer = document.getElementById("dd-drawer");
  if (drawer) drawer.style.display = "none";
}

async function openDeepDive() {
  const ids = [..._selected];
  if (!ids.length) { toast("Select at least one finding", "warn"); return; }
  openDrawer(`AI Deep Dive, ${ids.length} finding(s)`);
  const body = document.getElementById("dd-drawer-body");
  clear(body);
  const focus = el("textarea", { class: "mono dd-focus", rows: "2",
    placeholder: "Optional focus, e.g. 'focus on auth flows and PII exposure'" });
  const runBtn = el("button", { class: "btn btn-sm dd-primary", text: "Analyze" });
  body.append(el("div", { class: "dd-section" }, [
    el("div", { class: "dd-label", text: "Focus (optional)" }),
    focus,
    el("div", { style: "margin-top:8px" }, runBtn),
    el("div", { class: "small dim", style: "margin-top:6px",
      text: "Analysis only, nothing is marked or scanned until you act on it." }),
  ]));
  const results = el("div", { id: "dd-results" });
  body.append(results);

  runBtn.addEventListener("click", async () => {
    clear(results);
    results.append(el("div", { class: "empty", text: "analyzing…" }));
    runBtn.disabled = true;
    try {
      const r = await apiPost("/api/reports/ai_analyze", { finding_ids: ids, focus: focus.value || "" });
      _lastAnalysis = r.analysis;
      renderAnalysis(results, r);
    } catch (e) {
      clear(results);
      const msg = (e.body && (e.body.detail || e.body.message)) || e.message;
      results.append(el("div", {
        class: "notice " + (e.status === 503 ? "notice-warn" : "notice-err"),
        text: e.status === 503 ? ("LLM unavailable: " + msg) : ("Deep dive failed: " + msg),
      }));
    } finally { runBtn.disabled = false; }
  });
}

function priChip(p) {
  const pr = (p || "medium").toLowerCase();
  const cls = { urgent: "critical", high: "high", medium: "medium", low: "low" }[pr] || "info";
  return el("span", { class: sevClass(cls), text: pr });
}

function renderAnalysis(root, resp) {
  clear(root);
  const a = resp.analysis || {};
  const meta = el("div", { class: "small dim", style: "margin-bottom:8px",
    text: `${resp.input_finding_count || 0} findings analyzed · ${resp.duration_ms || 0} ms`
          + (resp.llm_record_id ? ` · record ${resp.llm_record_id}` : "") });
  root.append(meta);

  if (a.summary) {
    root.append(el("div", { class: "dd-section" }, [
      el("div", { class: "dd-label", text: "Summary" }),
      el("div", { class: "dd-summary", text: a.summary }),
    ]));
  }

  // Prioritization
  const prio = (a.prioritization || []);
  if (prio.length) {
    const items = prio
      .slice()
      .sort((x, y) => (x.rank || 99) - (y.rank || 99))
      .map((p) => el("div", { class: "dd-card" }, [
        el("div", { class: "row-between" }, [
          el("div", {}, [
            el("span", { class: "dd-rank", text: "#" + (p.rank ?? "?") }),
            el("span", { class: "mono small", text: " " + (p.finding_id || "") }),
          ]),
          priChip(p.suggested_priority),
        ]),
        el("div", { class: "small", text: p.reasoning || "" }),
        jumpLink(p.finding_id),
      ]));
    root.append(section("Prioritization", items));
  }

  // Attack chains
  const chains = (a.attack_chains || []);
  if (chains.length) {
    const items = chains.map((c) => el("div", { class: "dd-card" }, [
      el("div", { class: "row-between" }, [
        el("strong", { text: c.name || "chain" }),
        c.severity ? sevSpan(c.severity) : null,
      ]),
      el("div", { class: "small", text: c.scenario || "" }),
      el("div", { class: "dd-chainids" }, (c.finding_ids || []).map((fid) => chip(fid))),
    ]));
    root.append(section("Attack chains", items));
  }

  // Follow-ups grouped by kind
  const fus = (a.follow_ups || []);
  if (fus.length) {
    const byKind = {};
    for (const f of fus) (byKind[f.kind || "manual"] = byKind[f.kind || "manual"] || []).push(f);
    const blocks = [];
    for (const [kind, arr] of Object.entries(byKind)) {
      blocks.push(el("div", { class: "dd-kindhdr", text: kind }));
      for (const f of arr) {
        blocks.push(el("div", { class: "dd-card" }, [
          el("div", { class: "mono small", text: (f.module_or_tool || kind) + " → " + (f.target || "") }),
          el("div", { class: "small", text: f.reasoning || "" }),
          Object.keys(f.params || {}).length
            ? el("pre", { class: "dd-params", text: JSON.stringify(f.params, null, 2) }) : null,
          setupLink(kind, f),
        ]));
      }
    }
    root.append(section("Follow-ups", blocks));
  }

  // Mark candidates (editable + apply)
  const mcs = (a.mark_candidates || []);
  if (mcs.length) {
    const rows = mcs.map((m) => {
      const chk = el("input", { type: "checkbox", class: "dd-mc-cb" });
      chk.checked = true;
      chk.dataset.fid = m.finding_id || "";
      const pr = el("select", { class: "dd-mc-pri" },
        ["urgent", "high", "medium", "low"].map((v) =>
          el("option", { value: v, text: v, selected: (m.priority || "medium") === v })));
      const plan = el("textarea", { class: "mono dd-mc-plan", rows: "3", value: m.plan_draft || "" });
      const card = el("div", { class: "dd-card" }, [
        el("div", { class: "row-between" }, [
          el("label", { class: "small" }, [chk, el("span", { class: "mono", text: " " + (m.finding_id || "") })]),
          pr,
        ]),
        plan,
      ]);
      card._mc = { chk, pr, plan };
      return card;
    });
    const applyBtn = el("button", { class: "btn btn-sm dd-primary", text: "Apply selected" });
    applyBtn.addEventListener("click", async () => {
      const candidates = rows
        .filter((c) => c._mc.chk.checked && c._mc.chk.dataset.fid)
        .map((c) => ({ finding_id: c._mc.chk.dataset.fid, priority: c._mc.pr.value, plan: c._mc.plan.value }));
      if (!candidates.length) { toast("Nothing selected to apply", "warn"); return; }
      applyBtn.disabled = true;
      try {
        const r = await apiPost("/api/reports/ai_apply", { mark_candidates: candidates });
        toast(`Applied ${r.created_count || 0} mark(s)`, "ok");
        await loadMarked();
      } catch (e) {
        toast("Apply failed: " + ((e.body && e.body.detail) || e.message), "err");
      } finally { applyBtn.disabled = false; }
    });
    root.append(section("Mark candidates", [...rows, el("div", { style: "margin-top:8px" }, applyBtn)]));
  }

  // Likely false positives
  const fps = (a.likely_false_positives || []);
  if (fps.length) {
    const items = fps.map((f) => el("div", { class: "dd-card dd-fp" }, [
      el("span", { class: "mono small", text: f.finding_id || "" }),
      el("div", { class: "small", text: f.reasoning || "" }),
      jumpLink(f.finding_id),
    ]));
    root.append(section("Likely false positives", items));
  }
}

function section(title, children) {
  return el("div", { class: "dd-section" }, [el("div", { class: "dd-label", text: title }), ...[].concat(children)]);
}
function sevSpan(sev) { const s = (sev || "info").toLowerCase(); return el("span", { class: sevClass(s), text: s }); }
function chip(fid) { return el("button", { class: "dd-fchip mono", onclick: () => jumpTo(fid), text: fid }); }
function jumpLink(fid) {
  if (!fid) return null;
  return el("button", { class: "btn btn-sm dd-jump", onclick: () => jumpTo(fid), text: "jump to finding" });
}

function jumpTo(fid) {
  if (!fid) return;
  const row = document.querySelector(`#findings-host tr[data-fid-row="${CSS.escape(fid)}"]`);
  if (row) {
    row.scrollIntoView({ behavior: "smooth", block: "center" });
    row.classList.add("dd-flash");
    setTimeout(() => row.classList.remove("dd-flash"), 1600);
  } else {
    toast("Finding not visible in the current list", "warn");
  }
}

/* "Set up in {Tab}", preload params via sessionStorage, then switch tabs */
const _KIND_TO_TAB = { scanner: "scanners", modkit: "modules", repeater: "repeater", crawl: "recon", manual: null };
function setupLink(kind, fu) {
  const tab = _KIND_TO_TAB[kind];
  if (!tab) return null;
  const label = tab.charAt(0).toUpperCase() + tab.slice(1);
  return el("button", { class: "btn btn-sm dd-setup", text: `Set up in ${label}`,
    onclick: () => {
      try {
        sessionStorage.setItem("dd_prefill_" + tab, JSON.stringify({
          from: "reports.deep_dive", kind, target: fu.target || "",
          module_or_tool: fu.module_or_tool || "", params: fu.params || {},
        }));
      } catch (e) { /* storage may be unavailable */ }
      location.hash = "#" + tab;
      toast(`Opened ${label} with suggestion preloaded`, "ok", 2000);
    } });
}

/* --------------------------------------------------------- recommendations */
async function openRecommendations() {
  openDrawer("AI recommendations");
  const body = document.getElementById("dd-drawer-body");
  clear(body);
  body.append(el("div", { class: "empty", text: "thinking…" }));
  try {
    const r = await apiGet("/api/reports/ai_recommendations");
    clear(body);
    if (r.summary) body.append(el("div", { class: "dd-summary", style: "margin-bottom:10px", text: r.summary }));
    const recs = r.recommendations || [];
    if (!recs.length) { body.append(el("div", { class: "empty", text: "no recommendations" })); return; }
    for (const rec of recs) {
      body.append(el("div", { class: "dd-card" }, [
        el("div", { class: "row-between" }, [
          el("strong", { text: rec.title || "recommendation" }),
          priChip(rec.priority),
        ]),
        el("div", { class: "small", text: rec.detail || "" }),
        rec.action_hint ? el("div", { class: "small dim", text: "→ " + rec.action_hint }) : null,
      ]));
    }
  } catch (e) {
    clear(body);
    const msg = (e.body && (e.body.detail || e.body.message)) || e.message;
    body.append(el("div", {
      class: "notice " + (e.status === 503 ? "notice-warn" : "notice-err"),
      text: e.status === 503 ? ("LLM unavailable: " + msg) : ("Failed: " + msg),
    }));
  }
}

/* --------------------------------------------------------- styles */
function ensureDeepDiveStyles() {
  if (document.getElementById("dd-styles")) return;
  const css = `
  .dd-cb-cell { width: 28px; text-align: center; }
  .dd-cb { cursor: pointer; }
  tr[data-fid-row].dd-flash > td { background: rgba(255, 210, 90, 0.25); transition: background .4s; }
  .dd-actionbar {
    position: fixed; left: 50%; bottom: 20px; transform: translateX(-50%);
    display: flex; gap: 10px; align-items: center;
    background: var(--panel, #1c2230); border: 1px solid var(--border, #39415a);
    padding: 8px 14px; border-radius: 10px; box-shadow: 0 6px 24px rgba(0,0,0,.35); z-index: 60;
  }
  .dd-count { font-size: 13px; font-weight: 600; margin-right: 4px; }
  .dd-primary { background: var(--accent, #5b8cff); color: #fff; border-color: transparent; }
  .dd-drawer {
    position: fixed; top: 0; right: 0; height: 100vh; width: min(520px, 94vw);
    display: flex; flex-direction: column; z-index: 70;
    background: var(--panel, #1c2230); border-left: 1px solid var(--border, #39415a);
    box-shadow: -8px 0 30px rgba(0,0,0,.4);
  }
  .dd-drawer-head {
    display: flex; justify-content: space-between; align-items: center;
    padding: 12px 16px; border-bottom: 1px solid var(--border, #39415a); flex: 0 0 auto;
  }
  .dd-drawer-body { padding: 14px 16px; overflow-y: auto; flex: 1 1 auto; }
  .dd-section { margin-bottom: 18px; }
  .dd-label { font-size: 12px; text-transform: uppercase; letter-spacing: .05em;
    opacity: .7; margin-bottom: 6px; font-weight: 700; }
  .dd-summary { font-size: 13px; line-height: 1.5; }
  .dd-card { border: 1px solid var(--border, #39415a); border-radius: 8px;
    padding: 10px; margin-bottom: 8px; }
  .dd-card .small { margin-top: 4px; }
  .dd-rank { font-weight: 700; }
  .dd-kindhdr { font-size: 11px; text-transform: uppercase; letter-spacing: .05em;
    opacity: .6; margin: 10px 0 4px; font-weight: 700; }
  .dd-params { font-size: 11px; background: rgba(0,0,0,.25); padding: 6px;
    border-radius: 6px; margin-top: 6px; white-space: pre-wrap; overflow-x: auto; }
  .dd-chainids { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; }
  .dd-fchip { font-size: 11px; padding: 2px 6px; border-radius: 6px;
    border: 1px solid var(--border, #39415a); background: transparent; cursor: pointer; color: inherit; }
  .dd-focus, .dd-mc-plan { width: 100%; }
  .dd-mc-pri { font-size: 12px; }
  .dd-jump, .dd-setup { margin-top: 6px; }
  .dd-fp { border-style: dashed; opacity: .9; }
  `;
  document.head.append(el("style", { id: "dd-styles", html: css }));
}
