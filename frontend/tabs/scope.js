/* Scope tab, paste/upload scope JSON, validate via POST /api/scope,
   load example, and test a target against POST /api/scope/check. */

import { apiGet, apiPost, el, clear, esc, state, toast, refreshHealth, isModuleMissing } from "/app.js";

/* Built-in example used as a fallback if the backend has no example endpoint. */
const EXAMPLE_SCOPE = {
  owner: "Example Corp",
  engagement: "web-pentest-2026",
  in_scope: {
    domains: ["example.com", "*.example.com"],
    hosts: ["10.0.0.0/24"],
    urls: ["https://app.example.com"],
    ports: [80, 443, 8080, 8443],
  },
  out_of_scope: {
    domains: ["corp.example.com"],
    hosts: ["10.0.0.5"],
  },
  notes: "Production only during the maintenance window. No DoS testing.",
};

export async function renderScope(view) {
  view.append(el("div", { class: "page-head" }, [
    el("h1", { text: "Scope" }),
    el("span", { class: "sub", text: "define and validate the engagement boundary" }),
  ]));

  view.append(el("div", { class: "grid grid-2" }, [buildEditor(), buildLoaded()]));
  view.append(buildChecker());
  view.append(buildBypassPanel());

  await loadCurrent();
  await loadBypass();
}

/* ------------------------------------------------------------- bypass panel */
function buildBypassPanel() {
  const panel = el("div", { class: "panel", id: "bypass-panel", style: "border-left: 3px solid #b11a1a;" }, [
    el("h2", { text: "⚠ Scope bypass (engagement mode)" }),
    el("div", { class: "panel-sub", text:
      "Turns off scope enforcement entirely for a bounded time. Use during live engagements when scope changes faster than you can edit the JSON. " +
      "Every bypass event is logged to reports/scope_overrides.jsonl. Cap is 8 hours per activation." }),
    el("div", { id: "bypass-status", style: "margin:12px 0; font-weight: 600;" }, "loading…"),
    el("div", { class: "form-row", id: "bypass-form" }, [
      el("label", { class: "fld" }, [
        el("span", { class: "fld-label", text: "Reason (engagement / ticket)" }),
        el("input", { id: "bp-reason", type: "text", placeholder: "e.g. NRK VDP, ticket #123" }),
      ]),
      el("label", { class: "fld", style: "max-width: 180px" }, [
        el("span", { class: "fld-label", text: "Operator (optional)" }),
        el("input", { id: "bp-operator", type: "text", placeholder: "your initials" }),
      ]),
      el("label", { class: "fld", style: "max-width: 140px" }, [
        el("span", { class: "fld-label", text: "Minutes (max 480)" }),
        el("input", { id: "bp-duration", type: "number", value: "60", min: "1", max: "480" }),
      ]),
    ]),
    el("div", { class: "btn-row", style: "margin-top:10px" }, [
      el("button", { class: "btn btn-danger", id: "bp-toggle", text: "Disable scope", onclick: toggleBypass,
        style: "background:#b11a1a; color:#fff; border-color:#b11a1a;" }),
      el("span", { class: "muted", style: "margin-left:12px; font-size:12px",
        text: "You'll be asked to confirm. Enforcement auto-returns when the timer expires." }),
    ]),
  ]);
  return panel;
}

async function loadBypass() {
  try {
    const r = await apiGet("/api/scope/bypass");
    renderBypassStatus(r.bypass || {});
  } catch (e) {
    const s = document.getElementById("bypass-status");
    if (s) s.textContent = isModuleMissing(e) ? "scope bypass not available on this server" : "could not load bypass state";
  }
}

function renderBypassStatus(b) {
  const s = document.getElementById("bypass-status");
  const btn = document.getElementById("bp-toggle");
  if (!s || !btn) return;
  if (b.enabled) {
    const sec = b.seconds_remaining || 0;
    const m = Math.floor(sec / 60), ss = sec % 60;
    s.innerHTML = `<span style="color:#ff6b6b;">● BYPASS ON</span>, reason: <span class="mono">${esc(b.reason || "")}</span>, ${m}m ${String(ss).padStart(2,"0")}s remaining`;
    btn.textContent = "Re-enable scope now";
    btn.style.background = "#1a7a1a"; btn.style.borderColor = "#1a7a1a";
  } else {
    s.innerHTML = `<span style="color:#1a7a1a;">● Scope enforcement ACTIVE</span>, every target is checked before any request.`;
    btn.textContent = "Disable scope";
    btn.style.background = "#b11a1a"; btn.style.borderColor = "#b11a1a";
  }
}

async function toggleBypass() {
  const btn = document.getElementById("bp-toggle");
  const currentlyOn = btn.textContent.includes("Re-enable");
  if (currentlyOn) {
    btn.disabled = true;
    try {
      await apiPost("/api/scope/bypass", { enabled: false });
      toast("Scope enforcement re-enabled", "info");
    } catch (e) { toast("Failed: " + e.message, "err"); }
    finally { btn.disabled = false; await loadBypass(); refreshHealth(); }
    return;
  }
  const reason = document.getElementById("bp-reason").value.trim();
  const operator = document.getElementById("bp-operator").value.trim();
  const duration = parseInt(document.getElementById("bp-duration").value || "60", 10);
  if (!reason) { toast("Reason is required when disabling scope", "err"); return; }
  const confirmed = window.prompt(
    `Disabling scope allows ALL targets for ${duration} minutes.\n\nType SKRU AV to confirm:`, "");
  if (confirmed !== "SKRU AV") { toast("Not confirmed, scope stays on", "info"); return; }
  btn.disabled = true;
  try {
    await apiPost("/api/scope/bypass", { enabled: true, reason, operator, duration_minutes: duration, confirm: "SKRU AV" });
    toast(`Scope DISABLED for ${duration} min, be careful`, "err");
  } catch (e) { toast("Failed: " + (e.message || e), "err"); }
  finally { btn.disabled = false; await loadBypass(); refreshHealth(); }
}

/* ------------------------------------------------------------- editor panel */
function buildEditor() {
  const ta = el("textarea", { class: "mono", id: "scope-json", rows: "14",
    placeholder: '{\n  "owner": "...",\n  "in_scope": { "domains": ["example.com"] }\n}' });
  const fileInput = el("input", { type: "file", accept: ".json,application/json", style: "display:none",
    id: "scope-file", onchange: onFile });
  async function onFile(e) {
    const f = e.target.files[0]; if (!f) return;
    ta.value = await f.text();
    toast(`Loaded ${f.name}`, "info");
  }
  const panel = el("div", { class: "panel" }, [
    el("div", { class: "row-between" }, [
      el("h2", { text: "Scope JSON" }),
      el("div", { class: "btn-row" }, [
        el("button", { class: "btn btn-sm", text: "Upload file", onclick: () => fileInput.click() }),
        el("button", { class: "btn btn-sm", text: "Load example", onclick: loadExample }),
      ]),
    ]),
    fileInput,
    ta,
    el("div", { class: "btn-row", style: "margin-top:10px" }, [
      el("button", { class: "btn btn-primary", text: "Validate & load", onclick: submit }),
      el("button", { class: "btn btn-ghost", text: "Clear", onclick: () => { ta.value = ""; } }),
    ]),
    el("div", { id: "scope-result", style: "margin-top:10px" }),
  ]);

  async function loadExample() {
    try {
      const ex = await apiGet("/api/scope/example");
      ta.value = JSON.stringify(ex, null, 2);
      toast("Loaded example from backend", "info");
    } catch (e) {
      ta.value = JSON.stringify(EXAMPLE_SCOPE, null, 2);
      toast("Loaded built-in example (backend has no /api/scope/example)", "info");
    }
  }

  async function submit() {
    const res = document.getElementById("scope-result");
    clear(res);
    let parsed;
    try { parsed = JSON.parse(ta.value); }
    catch (e) {
      res.append(el("div", { class: "notice notice-err", text: "Invalid JSON: " + e.message }));
      return;
    }
    try {
      const out = await apiPost("/api/scope", parsed);
      const ok = out.ok !== false && !(out.errors && out.errors.length);
      if (ok) {
        state.scope = out.scope || parsed;
        state.scopeLoaded = true;
        res.append(el("div", { class: "notice notice-info", text: "Scope validated and loaded." }));
        toast("Scope loaded", "ok");
        renderLoaded(state.scope);
        refreshHealth();
      } else {
        const errs = (out.errors || ["validation failed"]);
        res.append(el("div", { class: "notice notice-err" }, [
          el("div", {}, "Validation errors:"),
          el("ul", { style: "margin:4px 0 0 18px" }, errs.map((x) => el("li", { text: String(x) }))),
        ]));
      }
    } catch (e) {
      if (isModuleMissing(e)) {
        res.append(el("div", { class: "notice notice-warn", text: "scope module not loaded yet" }));
      } else {
        const body = e.body && typeof e.body === "object" ? JSON.stringify(e.body) : e.body;
        res.append(el("div", { class: "notice notice-err", text: `Rejected (${e.status}): ${body || e.message}` }));
      }
    }
  }

  return panel;
}

/* ------------------------------------------------------- currently loaded */
function buildLoaded() {
  return el("div", { class: "panel" }, [
    el("h2", { text: "Currently loaded" }),
    el("div", { id: "scope-loaded" }, el("div", { class: "empty", text: "no scope loaded" })),
  ]);
}

async function loadCurrent() {
  try {
    const cur = await apiGet("/api/scope");
    if (cur && (cur.scope || cur.owner || cur.in_scope)) {
      const scope = cur.scope || cur;
      state.scope = scope; state.scopeLoaded = true;
      renderLoaded(scope);
      const ta = document.getElementById("scope-json");
      if (ta && !ta.value) ta.value = JSON.stringify(scope, null, 2);
    }
  } catch { /* none loaded, leave placeholder */ }
}

function renderLoaded(scope) {
  const host = document.getElementById("scope-loaded");
  if (!host) return;
  clear(host);
  if (!scope) { host.append(el("div", { class: "empty", text: "no scope loaded" })); return; }
  host.append(el("div", { class: "stack" }, [
    row("owner", scope.owner),
    row("engagement", scope.engagement),
    scope.in_scope ? listBlock("in scope", scope.in_scope, false) : null,
    scope.out_of_scope ? listBlock("out of scope", scope.out_of_scope, true) : null,
    scope.notes ? el("div", {}, [el("span", { class: "muted small", text: "notes" }),
      el("div", { class: "pre-panel", style: "max-height:120px", text: scope.notes })]) : null,
  ]));
}

function row(label, val) {
  return el("div", { class: "row-between" }, [
    el("span", { class: "muted small", text: label }),
    el("span", { class: "mono", text: val || "-" }),
  ]);
}

function listBlock(label, obj, oos) {
  const items = [];
  for (const [k, arr] of Object.entries(obj || {})) {
    for (const v of [].concat(arr)) {
      items.push(el("span", { class: oos ? "oos" : "tag in-scope", text: `${k}: ${v}` }));
    }
  }
  return el("div", {}, [
    el("span", { class: "muted small", text: label }),
    el("div", { class: "chip-set", style: "margin-top:4px" }, items.length ? items : el("span", { class: "muted small", text: "-" })),
  ]);
}

/* ---------------------------------------------------------- target checker */
function buildChecker() {
  const input = el("input", { type: "text", class: "mono", id: "scope-test",
    placeholder: "host, port, or URL, e.g. app.example.com:8443 or https://example.com" });
  const out = el("div", { class: "pips", id: "scope-check-out" });

  async function check() {
    clear(out);
    const target = input.value.trim();
    if (!target) return;
    try {
      const r = await apiPost("/api/scope/check", { target });
      // Accept several shapes: {fields:{host:bool}}, {host, port, url}, {in_scope:bool}
      const fields = r.fields || r.in_scope && typeof r.in_scope === "object" ? (r.fields || r.in_scope) : r;
      const known = ["host", "port", "url", "domain", "ip"];
      let shown = 0;
      for (const f of known) {
        if (fields[f] === undefined) continue;
        shown++;
        const ok = !!fields[f];
        out.append(el("div", { class: `pip ${ok ? "ok" : "no"}` }, [
          el("span", { class: "mk" }),
          el("span", { text: `${f}: ${ok ? "in scope" : "OUT OF SCOPE"}` }),
        ]));
      }
      if (!shown) {
        const ok = !!(r.in_scope ?? r.allowed ?? r.ok);
        out.append(el("div", { class: `pip ${ok ? "ok" : "no"}` }, [
          el("span", { class: "mk" }),
          el("span", { text: ok ? "target is IN SCOPE" : "target is OUT OF SCOPE" }),
        ]));
      }
    } catch (e) {
      out.append(el("div", { class: "pip na" }, [
        el("span", { class: "mk" }),
        el("span", { text: isModuleMissing(e) ? "scope module not loaded yet" : "check failed: " + e.message }),
      ]));
    }
  }
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") check(); });

  return el("div", { class: "panel" }, [
    el("h2", { text: "Test target against scope" }),
    el("div", { class: "panel-sub", text: "Green = in scope, red = out of scope." }),
    el("div", { class: "form-row" }, [
      el("label", { class: "fld", style: "flex:1" }, input),
      el("button", { class: "btn btn-primary", text: "Check", onclick: check }),
    ]),
    out,
  ]);
}
