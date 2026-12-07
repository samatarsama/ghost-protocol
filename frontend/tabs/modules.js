/* Modules tab, a visual, Metasploit-console-inspired browser + runner for the
   detection module framework (modkit). Detection only: the backend refuses any
   exploit/payload/post-exploitation module.

   Layout:
     • left  , module tree by kind, searchable, with count badges
     • center, selected module: meta, severity, references, options form, Run
     • right , result panel (status pill, summary, evidence) + run-history drawer
   Top bar has a "Quick audit" picker (config_audit + vuln_check) over one URL.

   Own .mk-* CSS, injected once, matches the dark theme variables. */

import {
  apiGet, apiPost, el, clear, toast, markFinding, sevClass, isModuleMissing,
} from "/app.js";

const STYLE_ID = "mk-style";
const NOT_LOADED =
  "The Modules framework isn't mounted yet (routes.modkit). Boot the backend to use it.";

const KIND_LABELS = {
  auxiliary: "Auxiliary",
  discovery: "Discovery",
  vuln_check: "Vuln Check",
  config_audit: "Config Audit",
  poc: "PoC",
};
const KIND_ORDER = ["auxiliary", "discovery", "vuln_check", "config_audit", "poc"];

let allModules = [];
let selected = null;
let filterText = "";

export async function renderModules(view) {
  ensureStyle();
  clear(view);

  view.append(el("div", { class: "page-head" }, [
    el("h1", { text: "Modules" }),
    el("span", { class: "sub", text: "detection & config-audit modules, use · set · run (no exploits)" }),
  ]));

  // Top bar: search + quick audit.
  const search = el("input", {
    type: "search", class: "mk-search", placeholder: "search modules…",
    oninput: (e) => { filterText = e.target.value.trim().toLowerCase(); renderTree(); },
  });
  const quickBtn = el("button", { class: "btn btn-sm", text: "Quick audit", onclick: openQuickAudit });
  view.append(el("div", { class: "mk-topbar" }, [
    search,
    el("div", { class: "mk-topbar-actions" }, [quickBtn]),
  ]));

  // Three-column grid.
  const tree = el("div", { class: "mk-tree", id: "mk-tree" });
  const center = el("div", { class: "mk-center", id: "mk-center" },
    el("div", { class: "empty", text: "select a module from the left" }));
  const right = el("div", { class: "mk-right", id: "mk-right" }, [
    el("div", { class: "mk-result", id: "mk-result" },
      el("div", { class: "empty", text: "run a module to see results" })),
    el("div", { class: "mk-history", id: "mk-history" }),
  ]);
  view.append(el("div", { class: "mk-grid" }, [tree, center, right]));

  // Load catalog.
  try {
    const res = await apiGet("/api/modkit/modules");
    allModules = res.modules || [];
  } catch (e) {
    tree.replaceChildren(errNotice(e, "modules"));
    return;
  }
  renderTree();
  loadHistory();
}

/* --------------------------------------------------------------- left tree */

function renderTree() {
  const tree = document.getElementById("mk-tree");
  if (!tree) return;
  clear(tree);
  const byKind = {};
  for (const m of allModules) (byKind[m.kind] ||= []).push(m);

  for (const kind of KIND_ORDER) {
    const mods = (byKind[kind] || []).filter((m) =>
      !filterText || (m.id + " " + m.name + " " + (m.references || []).join(" "))
        .toLowerCase().includes(filterText));
    if (!mods.length && filterText) continue;
    const group = el("div", { class: "mk-group" });
    group.append(el("div", { class: "mk-group-head" }, [
      el("span", { text: KIND_LABELS[kind] || kind }),
      el("span", { class: "mk-badge", text: String(mods.length) }),
    ]));
    for (const m of mods.sort((a, b) => a.id.localeCompare(b.id))) {
      const row = el("div", {
        class: "mk-mod" + (selected && selected.id === m.id ? " active" : ""),
        onclick: () => selectModule(m.id),
      }, [
        el("span", { class: "mk-mod-name", text: m.id.split("/")[1] }),
        el("span", { class: sevClass(m.severity), text: m.severity }),
      ]);
      group.append(row);
    }
    tree.append(group);
  }
  if (!tree.children.length) tree.append(el("div", { class: "empty", text: "no modules match" }));
}

/* ------------------------------------------------------------- center panel */

async function selectModule(id) {
  let meta;
  try {
    meta = await apiGet(`/api/modkit/modules/${encodeURIComponent(id)}`);
  } catch (e) {
    toast("Failed to load module: " + e.message, "error");
    return;
  }
  selected = meta;
  renderTree();
  const center = document.getElementById("mk-center");
  clear(center);

  center.append(el("div", { class: "mk-mod-head" }, [
    el("h2", { text: meta.name }),
    el("span", { class: sevClass(meta.severity), text: meta.severity }),
  ]));
  center.append(el("div", { class: "mk-mod-id mono small", text: meta.id }));
  center.append(el("p", { class: "mk-desc", text: meta.description }));

  if ((meta.references || []).length) {
    center.append(el("div", { class: "mk-refs" }, [
      el("span", { class: "muted small", text: "refs: " }),
      ...meta.references.map((r) => refLink(r)),
    ]));
  }

  // Options form.
  const form = el("div", { class: "mk-form" });
  const inputs = {};
  for (const opt of meta.options || []) {
    inputs[opt.name] = optionField(opt, form);
  }
  center.append(el("div", { class: "mk-form-wrap" }, [
    el("h3", { text: "Options" }),
    form.children.length ? form : el("div", { class: "muted small", text: "no options" }),
  ]));

  const runBtn = el("button", { class: "btn btn-primary btn-sm", text: "Run",
    onclick: () => runModule(meta, inputs, runBtn) });
  center.append(el("div", { class: "btn-row", style: "margin-top:10px" }, [runBtn]));
}

function optionField(opt, form) {
  let input;
  if (opt.kind === "bool") {
    input = el("input", { type: "checkbox" });
    input.checked = !!opt.default;
  } else if (opt.choices) {
    input = el("select", { class: "mono" },
      opt.choices.map((c) => el("option", { value: c, text: c, selected: c === opt.default })));
  } else if (opt.kind === "int" || opt.kind === "port") {
    input = el("input", { type: "number", class: "mono", value: opt.default ?? "" });
  } else if (opt.kind === "text") {
    input = el("textarea", { class: "mono", rows: "3", text: opt.default ?? "" });
  } else {
    input = el("input", { type: "text", class: "mono", value: opt.default ?? "",
      placeholder: opt.kind === "url" ? "http://127.0.0.1:8080/" : "" });
  }
  form.append(el("label", { class: "fld mk-opt" }, [
    el("span", { class: opt.required ? "req" : "" }, [
      opt.name, el("span", { class: "muted small", text: opt.description ? ", " + opt.description : "" }),
    ]),
    input,
  ]));
  return input;
}

function readInputs(meta, inputs) {
  const options = {};
  for (const opt of meta.options || []) {
    const node = inputs[opt.name];
    if (!node) continue;
    options[opt.name] = opt.kind === "bool" ? node.checked : node.value;
  }
  return options;
}

/* ------------------------------------------------------------- run + result */

async function runModule(meta, inputs, btn) {
  const options = readInputs(meta, inputs);
  const resultBox = document.getElementById("mk-result");
  btn.disabled = true; btn.textContent = "Running…";
  try {
    const envelope = await apiPost("/api/modkit/run", { module_id: meta.id, options });
    renderResult(envelope, meta);
    loadHistory();
  } catch (e) {
    resultBox.replaceChildren(errNotice(e, "run"));
  } finally {
    btn.disabled = false; btn.textContent = "Run";
  }
}

function renderResult(envelope, meta) {
  const box = document.getElementById("mk-result");
  clear(box);
  const r = envelope.result || {};
  box.append(el("div", { class: "mk-result-head" }, [
    el("span", { class: "mk-pill mk-pill-" + (r.status || "error"), text: r.status || "error" }),
    el("span", { class: "muted small", text: `${envelope.duration_ms ?? r.duration_ms ?? 0}ms` }),
  ]));
  box.append(el("div", { class: "mk-summary", text: r.summary || "" }));

  if (envelope.pushed_findings) {
    box.append(el("div", { class: "mk-pushed muted small",
      text: `pushed ${envelope.pushed_findings} finding(s) to Reports` }));
  }

  box.append(el("h4", { text: "Evidence" }));
  box.append(el("pre", { class: "mk-json", text: JSON.stringify(r.evidence || {}, null, 2) }));

  const actions = el("div", { class: "btn-row", style: "margin-top:8px; flex-wrap:wrap" });
  if ((r.findings || []).length && !envelope.pushed_findings) {
    actions.append(el("button", { class: "btn btn-sm", text: "Push to Reports",
      onclick: () => pushFindings(r.findings) }));
  }
  actions.append(el("button", { class: "btn btn-sm", text: "Run again",
    onclick: () => selectModule((meta || selected).id) }));
  // Open in Repeater, if that tab is available.
  const probeUrl = (envelope.options && (envelope.options.URL || envelope.options.url)) || "";
  if (probeUrl) {
    actions.append(el("button", { class: "btn btn-sm", text: "Open in Repeater",
      onclick: () => openInRepeater(probeUrl) }));
  }
  box.append(actions);
}

async function pushFindings(findings) {
  let n = 0;
  for (const f of findings) {
    try {
      await markFinding({
        target: f.target, title: f.title, source: "modkit",
        severity: f.severity || "info", note: f.evidence || "",
      });
      n++;
    } catch (_) { /* best effort */ }
  }
  toast(`Pushed ${n} finding(s) to Reports`, n ? "success" : "error");
}

function openInRepeater(url) {
  // Hand the probe URL to a Repeater tab if a parallel agent built one.
  try {
    sessionStorage.setItem("repeater.prefill", JSON.stringify({ method: "GET", url }));
  } catch (_) { /* ignore */ }
  if (location.hash.replace(/^#/, "") === "repeater") { location.reload(); }
  else { location.hash = "#repeater"; }
  toast("Loaded probe into Repeater (if available)", "info");
}

/* ----------------------------------------------------------- quick audit */

async function openQuickAudit() {
  const auditable = allModules.filter((m) => m.kind === "config_audit" || m.kind === "vuln_check");
  const urlInput = el("input", { type: "text", class: "mono", placeholder: "http://127.0.0.1:8080/",
    style: "width:100%" });
  const boxes = auditable.map((m) => {
    const cb = el("input", { type: "checkbox" }); cb.checked = true;
    cb.dataset.id = m.id;
    return el("label", { class: "check" }, [cb, el("span", { text: m.id })]);
  });
  const resultHost = el("div", { class: "mk-qa-results" });
  const runBtn = el("button", { class: "btn btn-primary btn-sm", text: "Run batch", onclick: run });

  const overlay = el("div", { class: "mk-overlay", onclick: (e) => { if (e.target === overlay) overlay.remove(); } });
  overlay.append(el("div", { class: "mk-modal" }, [
    el("div", { class: "row-between" }, [
      el("h3", { text: "Quick audit" }),
      el("button", { class: "btn btn-sm", text: "✕", onclick: () => overlay.remove() }),
    ]),
    el("label", { class: "fld" }, [el("span", { class: "req", text: "target URL" }), urlInput]),
    el("div", { class: "form-grid mk-qa-grid" }, boxes),
    el("div", { class: "btn-row", style: "margin:8px 0" }, [runBtn]),
    resultHost,
  ]));
  document.body.append(overlay);

  async function run() {
    const url = urlInput.value.trim();
    if (!url) { toast("Enter a target URL", "error"); return; }
    const ids = boxes.map((b) => b.querySelector("input")).filter((c) => c.checked).map((c) => c.dataset.id);
    if (!ids.length) { toast("Select at least one module", "error"); return; }
    runBtn.disabled = true; runBtn.textContent = "Running…";
    clear(resultHost);
    try {
      const res = await apiPost("/api/modkit/batch_run", { module_ids: ids, options: { URL: url } });
      renderBatchTable(resultHost, res.results || []);
      loadHistory();
    } catch (e) {
      resultHost.replaceChildren(errNotice(e, "batch"));
    } finally {
      runBtn.disabled = false; runBtn.textContent = "Run batch";
    }
  }
}

function renderBatchTable(host, results) {
  const rows = results.map((env) => {
    const r = env.result || {};
    return el("tr", {}, [
      el("td", { class: "mono small", text: env.module_id }),
      el("td", {}, el("span", { class: "mk-pill mk-pill-" + (r.status || "error"), text: r.status || "error" })),
      el("td", { class: "small", text: r.summary || "" }),
      el("td", { class: "small", text: String(env.pushed_findings || 0) }),
    ]);
  });
  host.append(el("table", { class: "tbl" }, [
    el("thead", {}, el("tr", {}, [
      el("th", { text: "module" }), el("th", { text: "status" }),
      el("th", { text: "summary" }), el("th", { text: "pushed" }),
    ])),
    el("tbody", {}, rows),
  ]));
}

/* ----------------------------------------------------------- run history */

async function loadHistory() {
  const host = document.getElementById("mk-history");
  if (!host) return;
  clear(host);
  host.append(el("h4", { text: "Run history" }));
  let runs = [];
  try {
    const res = await apiGet("/api/modkit/runs?limit=50");
    runs = res.runs || [];
  } catch (_) { host.append(el("div", { class: "muted small", text: "-" })); return; }
  if (!runs.length) { host.append(el("div", { class: "muted small", text: "no runs yet" })); return; }
  for (const run of runs) {
    const r = run.result || {};
    host.append(el("div", { class: "mk-hist-row" }, [
      el("span", { class: "mk-pill mk-pill-" + (r.status || "error"), text: r.status || "error" }),
      el("span", { class: "mono small", text: run.module_id }),
      el("span", { class: "muted small", text: (run.at || "").replace("T", " ").replace("Z", "") }),
    ]));
  }
}

/* --------------------------------------------------------------- helpers */

function refLink(ref) {
  let href = null;
  if (/^CVE-/i.test(ref)) href = "https://nvd.nist.gov/vuln/detail/" + ref;
  else if (/^CWE-(\d+)/i.test(ref)) href = "https://cwe.mitre.org/data/definitions/" + ref.match(/\d+/)[0] + ".html";
  else if (/^https?:\/\//.test(ref)) href = ref;
  return href
    ? el("a", { class: "mk-ref", href, target: "_blank", rel: "noopener noreferrer", text: ref })
    : el("span", { class: "mk-ref", text: ref });
}

function errNotice(e, what) {
  return el("div", {
    class: "notice " + (isModuleMissing(e) ? "notice-warn" : "notice-err"),
    text: isModuleMissing(e) ? NOT_LOADED : `Failed to load ${what}: ${e.message}`,
  });
}

function ensureStyle() {
  if (document.getElementById(STYLE_ID)) return;
  const s = document.createElement("style");
  s.id = STYLE_ID;
  s.textContent = CSS;
  document.head.append(s);
}

const CSS = `
.mk-topbar { display:flex; justify-content:space-between; align-items:center; gap:10px; margin-bottom:10px; }
.mk-search { flex:1; max-width:380px; padding:6px 10px; background:var(--panel); color:var(--fg);
  border:1px solid var(--border); border-radius:var(--radius-sm); }
.mk-grid { display:grid; grid-template-columns:230px 1fr 340px; gap:var(--gap); align-items:start; }
.mk-tree { background:var(--panel); border:1px solid var(--border); border-radius:var(--radius);
  padding:8px; max-height:72vh; overflow:auto; }
.mk-group { margin-bottom:10px; }
.mk-group-head { display:flex; justify-content:space-between; align-items:center;
  font-size:11px; text-transform:uppercase; letter-spacing:.06em; color:var(--fg-muted);
  padding:4px 6px; }
.mk-badge { background:var(--panel-alt); border:1px solid var(--border); border-radius:10px;
  padding:0 7px; font-size:11px; color:var(--fg-dim); }
.mk-mod { display:flex; justify-content:space-between; align-items:center; gap:6px;
  padding:5px 8px; border-radius:var(--radius-sm); cursor:pointer; }
.mk-mod:hover { background:var(--panel-alt); }
.mk-mod.active { background:var(--accent-dim); }
.mk-mod-name { font-family:var(--mono); font-size:12px; color:var(--fg); }
.mk-center, .mk-right > div { background:var(--panel); border:1px solid var(--border);
  border-radius:var(--radius); padding:14px; }
.mk-right { display:flex; flex-direction:column; gap:var(--gap); }
.mk-mod-head { display:flex; align-items:center; gap:10px; }
.mk-mod-id { color:var(--fg-muted); margin:2px 0 8px; }
.mk-desc { color:var(--fg-dim); font-size:13px; }
.mk-refs { display:flex; flex-wrap:wrap; gap:6px; align-items:center; margin:6px 0 12px; }
.mk-ref { font-size:11px; font-family:var(--mono); color:var(--accent);
  border:1px solid var(--border); border-radius:4px; padding:1px 6px; text-decoration:none; }
.mk-form .mk-opt { display:block; margin-bottom:9px; }
.mk-form .mk-opt > span { display:block; font-size:12px; margin-bottom:3px; color:var(--fg-dim); }
.mk-form input[type=text], .mk-form input[type=number], .mk-form select, .mk-form textarea {
  width:100%; padding:6px 9px; background:var(--bg-alt); color:var(--fg);
  border:1px solid var(--border); border-radius:var(--radius-sm); }
.mk-result-head { display:flex; align-items:center; gap:10px; margin-bottom:6px; }
.mk-pill { text-transform:uppercase; font-size:11px; font-weight:600; letter-spacing:.04em;
  padding:2px 9px; border-radius:11px; border:1px solid var(--border); }
.mk-pill-ok { background:var(--green-bg); color:var(--green); border-color:var(--green); }
.mk-pill-vulnerable { background:var(--red-bg); color:var(--red); border-color:var(--red); }
.mk-pill-not_vulnerable { background:var(--green-bg); color:var(--green); }
.mk-pill-indeterminate { background:var(--amber-bg); color:var(--amber); border-color:var(--amber); }
.mk-pill-error { background:var(--red-bg); color:var(--red); }
.mk-summary { font-size:13px; color:var(--fg); margin-bottom:6px; }
.mk-pushed { margin-bottom:6px; }
.mk-json { background:var(--bg-alt); border:1px solid var(--border-soft); border-radius:var(--radius-sm);
  padding:9px; font-family:var(--mono); font-size:11px; max-height:300px; overflow:auto;
  white-space:pre-wrap; word-break:break-word; color:var(--fg-dim); }
.mk-history { max-height:40vh; overflow:auto; }
.mk-hist-row { display:flex; align-items:center; gap:8px; padding:4px 2px;
  border-bottom:1px solid var(--border-soft); }
.mk-overlay { position:fixed; inset:0; background:rgba(0,0,0,.55); display:flex;
  align-items:flex-start; justify-content:center; z-index:50; padding:6vh 10px; }
.mk-modal { background:var(--panel); border:1px solid var(--border); border-radius:var(--radius);
  padding:16px; width:min(640px, 94vw); max-height:84vh; overflow:auto; }
.mk-qa-grid { grid-template-columns:1fr 1fr; }
.mk-qa-results { margin-top:8px; }
@media (max-width:1050px){ .mk-grid { grid-template-columns:1fr; } }
`;
