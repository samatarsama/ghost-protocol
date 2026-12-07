/* OWASP tab, run the OWASP Top 10 (2021) hunter against one target.
   Mirrors the scanners tab: a form posts to /api/owasp/scan, the job is polled,
   and findings are grouped by category with severity colors + Mark buttons.
   Graceful notice when the module / router isn't mounted yet. */

import {
  apiGet, apiPost, el, clear, toast, pollJob, markFinding, sevClass, isModuleMissing,
} from "/app.js";

const CATEGORIES = [
  ["A01", "Broken Access Control"],
  ["A02", "Cryptographic Failures"],
  ["A03", "Injection"],
  ["A04", "Insecure Design"],
  ["A05", "Security Misconfiguration"],
  ["A06", "Vulnerable & Outdated Components"],
  ["A07", "Identification & Authentication Failures"],
  ["A08", "Software & Data Integrity Failures"],
  ["A09", "Security Logging & Monitoring Failures"],
  ["A10", "Server-Side Request Forgery"],
];

const boxes = {};
let urlInput;

export async function renderOwasp(view) {
  view.append(el("div", { class: "page-head" }, [
    el("h1", { text: "OWASP Top 10" }),
    el("span", { class: "sub", text: "check a target for A01–A10:2021 category findings" }),
  ]));

  // Try to load the live category catalog; fall back to the static list.
  let cats = CATEGORIES;
  try {
    const res = await apiGet("/api/owasp/categories");
    if (res && Array.isArray(res.categories) && res.categories.length) {
      cats = res.categories.map((c) => [c.id, c.title]);
    }
  } catch (_) { /* module not mounted yet; use static list */ }

  urlInput = el("input", { type: "text", class: "mono", placeholder: "http://127.0.0.1:8080/?q=1",
    style: "width:100%" });

  const checks = cats.map(([id, title]) => {
    const cb = el("input", { type: "checkbox" });
    cb.checked = true;
    boxes[id] = cb;
    return el("label", { class: "check" }, [cb, el("span", { text: `${id} · ${title}` })]);
  });

  const allBtn = el("button", { class: "btn btn-sm", text: "All", onclick: () => toggleAll(true) });
  const noneBtn = el("button", { class: "btn btn-sm", text: "None", onclick: () => toggleAll(false) });
  const runBtn = el("button", { class: "btn btn-primary btn-sm", text: "Run scan", onclick: () => run(runBtn) });

  view.append(el("div", { class: "panel" }, [
    el("label", { class: "fld" }, [el("span", { class: "req", text: "target URL" }), urlInput]),
    el("div", { class: "row-between", style: "margin:8px 0 4px" }, [
      el("h3", { text: "Categories" }),
      el("div", { class: "btn-row" }, [allBtn, noneBtn]),
    ]),
    el("div", { class: "form-grid" }, checks),
    el("div", { class: "btn-row", style: "margin-top:10px" }, [runBtn]),
  ]));

  view.append(el("div", { class: "panel" }, [
    el("div", { class: "row-between" }, [
      el("h2", { text: "Findings" }),
      el("span", { class: "muted small", id: "owasp-status", text: "" }),
    ]),
    el("div", { class: "btn-row", id: "owasp-actions", style: "margin-bottom:8px" }),
    el("div", { id: "owasp-results" },
      el("div", { class: "empty", text: "configure categories and run a scan" })),
  ]));
}

function toggleAll(val) {
  for (const id in boxes) boxes[id].checked = val;
}

function setStatus(txt, spin) {
  const s = document.getElementById("owasp-status");
  if (!s) return;
  clear(s);
  if (spin) s.append(el("span", { class: "spin", style: "margin-right:6px;vertical-align:middle" }));
  if (txt) s.append(document.createTextNode(txt));
}

async function run(btn) {
  const url = (urlInput.value || "").trim();
  if (!url) { toast("target URL is required", "err"); return; }
  const categories = Object.keys(boxes).filter((id) => boxes[id].checked);
  if (!categories.length) { toast("select at least one category", "err"); return; }

  btn.disabled = true;
  setStatus("submitting…", true);
  clearActions();
  try {
    const res = await apiPost("/api/owasp/scan", { url, categories });
    const jobId = res.job_id ?? res.id ?? res.jobId;
    if (jobId == null) { setStatus("", false); renderResult(res.result ?? res); return; }
    setStatus("running OWASP scan…", true);
    const job = await pollJob(jobId, (j) => {
      if (j.progress != null) setStatus(`OWASP scan, ${j.progress}%`, true);
    });
    setStatus("", false);
    renderResult(job.result || job);
  } catch (e) {
    setStatus("", false);
    renderNotice(e);
  } finally {
    btn.disabled = false;
  }
}

function clearActions() {
  const a = document.getElementById("owasp-actions");
  if (a) clear(a);
}

function renderResult(result) {
  const host = document.getElementById("owasp-results");
  clear(host);
  const findings = Array.isArray(result) ? result : (result && result.findings) || [];
  const stages = (result && result.stages) || [];

  // Summary / export actions.
  const actions = document.getElementById("owasp-actions");
  if (actions) {
    clear(actions);
    actions.append(el("span", { class: "muted small", style: "margin-right:auto",
      text: `${findings.length} finding(s)` + (result.pushed != null
        ? ` · ${result.pushed} pushed, ${result.cached} cached` : "") }));
    const exp = el("a", { class: "btn btn-sm", href: "/api/reports/export?format=html",
      target: "_blank", text: "Export report (HTML)" });
    actions.append(exp);
  }

  if (!findings.length) {
    host.append(el("div", { class: "empty", text: "no findings" }));
    if (stages.length) host.append(stageTable(stages));
    return;
  }

  // Group by category.
  const groups = {};
  for (const f of findings) {
    const cat = f.category || "?";
    (groups[cat] = groups[cat] || []).push(f);
  }
  Object.keys(groups).sort().forEach((cat) => {
    const items = groups[cat];
    host.append(el("div", { class: "row-between", style: "margin:14px 0 6px" }, [
      el("h3", { text: `${cat}, ${items.length} finding(s)` }),
    ]));
    host.append(el("table", { class: "tbl" }, [
      el("thead", {}, el("tr", {}, ["severity", "title", "evidence", ""].map((x) => el("th", { text: x })))),
      el("tbody", {}, items.map((f) => findingRow(f))),
    ]));
  });

  if (stages.length) {
    host.append(el("h3", { text: "Stages", style: "margin:16px 0 6px" }));
    host.append(stageTable(stages));
  }
}

function findingRow(f) {
  const sev = (f.severity || "info").toLowerCase();
  const title = f.title || "finding";
  const evidence = typeof f.evidence === "string" ? f.evidence : "";
  const markBtn = el("button", { class: "btn btn-sm", text: "Mark for deeper testing",
    onclick: async (e) => {
      e.target.disabled = true;
      try {
        await markFinding({
          target: f.target || "", kind: f.category || "owasp", source: "owasp",
          severity: sev, title, note: evidence.slice(0, 200),
        });
        e.target.textContent = "✓ marked";
      } catch (err) {
        e.target.disabled = false;
        toast("Mark failed: " + (err.message || err), "err");
      }
    } });
  return el("tr", {}, [
    el("td", {}, el("span", { class: sevClass(sev), text: sev })),
    el("td", {}, [
      el("div", { text: title }),
      f.cwe ? el("div", { class: "muted small mono", text: f.cwe }) : "",
    ]),
    el("td", { class: "small", text: evidence.slice(0, 160) }),
    el("td", {}, markBtn),
  ]);
}

function stageTable(stages) {
  return el("table", { class: "tbl" }, [
    el("thead", {}, el("tr", {}, ["category", "findings", "duration (s)", "error"].map((x) => el("th", { text: x })))),
    el("tbody", {}, stages.map((s) => el("tr", {}, [
      el("td", { class: "mono small", text: s.category }),
      el("td", { text: String(s.findings_count ?? 0) }),
      el("td", { class: "mono small", text: String(s.duration ?? "") }),
      el("td", { class: "small", text: s.error || s.skipped || "" }),
    ]))),
  ]);
}

function renderNotice(e) {
  const host = document.getElementById("owasp-results");
  clear(host);
  host.append(el("div", {
    class: "notice " + (isModuleMissing(e) ? "notice-warn" : "notice-err"),
    text: isModuleMissing(e)
      ? "OWASP module not mounted yet (add the routes.owasp block to app.py)."
      : "scan failed: " + ((e.body && e.body.detail) || e.message || e),
  }));
}
