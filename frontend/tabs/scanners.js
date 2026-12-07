/* Scanners tab, one card per scanner. Each card mirrors the scanner's CLI
   flags, runs via POST /api/scanners/{name}, polls the job, and shows findings
   with severity colors + Mark buttons. Graceful 404 when module isn't loaded. */

import { apiPost, el, clear, toast, pollJob, markFinding, sevClass, isModuleMissing } from "/app.js";

/* Field spec: {name, label, type, placeholder, default, options}.
   These mirror typical CLI flags for each scanner; the backend agent targets
   this body shape (keys == flag names without dashes). */
const SCANNERS = [
  { name: "portscan", title: "Port scanner", icon: "▤", fields: [
    { name: "target", label: "target host / CIDR", type: "text", mono: true, req: true, placeholder: "example.com" },
    { name: "ports", label: "ports", type: "text", mono: true, placeholder: "1-1024,8080" },
    { name: "rate", label: "rate", type: "number", default: 500 },
    { name: "udp", label: "UDP scan", type: "check" },
  ]},
  { name: "sqli", title: "SQLi scanner", icon: "⛁", fields: [
    { name: "url", label: "target URL", type: "text", mono: true, req: true, placeholder: "https://example.com/?id=1" },
    { name: "param", label: "param", type: "text", mono: true, placeholder: "id" },
    { name: "technique", label: "technique", type: "select", options: ["auto", "boolean", "time", "union", "error"] },
    { name: "level", label: "level", type: "number", default: 1 },
  ]},
  { name: "xss", title: "XSS scanner", icon: "✗", fields: [
    { name: "url", label: "target URL", type: "text", mono: true, req: true, placeholder: "https://example.com/search" },
    { name: "param", label: "param", type: "text", mono: true, placeholder: "q" },
    { name: "context", label: "context", type: "select", options: ["auto", "html", "attr", "js"] },
    { name: "blind", label: "blind XSS", type: "check" },
  ]},
  { name: "promptinject", title: "Prompt injection scanner", icon: "❖", fields: [
    { name: "endpoint", label: "LLM endpoint URL", type: "text", mono: true, req: true, placeholder: "https://example.com/api/chat" },
    { name: "field", label: "input field", type: "text", mono: true, placeholder: "message" },
    { name: "payloadset", label: "payload set", type: "select", options: ["default", "jailbreak", "exfil", "all"] },
  ]},
  { name: "fuzzer", title: "Fuzzer", icon: "∿", fields: [
    { name: "url", label: "target URL (FUZZ marker)", type: "text", mono: true, req: true, placeholder: "https://example.com/FUZZ" },
    { name: "wordlist", label: "wordlist", type: "text", mono: true, placeholder: "common.txt" },
    { name: "threads", label: "threads", type: "number", default: 20 },
    { name: "mc", label: "match codes", type: "text", mono: true, placeholder: "200,204,301,403" },
  ]},
];

export async function renderScanners(view) {
  view.append(el("div", { class: "page-head" }, [
    el("h1", { text: "Scanners" }),
    el("span", { class: "sub", text: "configure & run active scanners" }),
  ]));

  view.append(el("div", { class: "grid grid-auto" }, SCANNERS.map(buildCard)));

  view.append(el("div", { class: "panel" }, [
    el("div", { class: "row-between" }, [
      el("h2", { text: "Findings" }),
      el("span", { class: "muted small", id: "scan-status", text: "" }),
    ]),
    el("div", { id: "scan-results" }, el("div", { class: "empty", text: "run a scanner to see findings" })),
  ]));
}

function buildCard(spec) {
  const inputs = {};
  const body = spec.fields.map((f) => {
    if (f.type === "check") {
      const cb = el("input", { type: "checkbox" }); inputs[f.name] = cb;
      return el("label", { class: "check" }, [cb, el("span", { text: f.label })]);
    }
    let input;
    if (f.type === "select") {
      input = el("select", {}, f.options.map((o) => el("option", { value: o, text: o })));
    } else {
      input = el("input", { type: f.type === "number" ? "number" : "text",
        class: f.mono ? "mono" : "", placeholder: f.placeholder || "",
        value: f.default != null ? f.default : "" });
    }
    inputs[f.name] = input;
    return el("label", { class: "fld" }, [el("span", { class: f.req ? "req" : "", text: f.label }), input]);
  });

  const btn = el("button", { class: "btn btn-primary btn-sm", text: "Run", onclick: run });

  async function run() {
    const payload = {};
    for (const f of spec.fields) {
      const node = inputs[f.name];
      if (f.type === "check") payload[f.name] = node.checked;
      else if (node.value !== "") payload[f.name] = f.type === "number" ? Number(node.value) : node.value;
    }
    const reqField = spec.fields.find((f) => f.req);
    if (reqField && !payload[reqField.name]) { toast(`${reqField.label} is required`, "err"); return; }
    btn.disabled = true;
    setStatus(`running ${spec.title}…`, true);
    try {
      const res = await apiPost(`/api/scanners/${spec.name}`, payload);
      await trackJob(res, spec);
    } catch (e) {
      setStatus("", false);
      renderNotice(e, `${spec.title}: scanner module not loaded yet`);
    } finally { btn.disabled = false; }
  }

  return el("div", { class: "panel" }, [
    el("div", { class: "row-between" }, [
      el("h3", {}, [el("span", { style: "color:var(--accent);margin-right:6px", text: spec.icon }), spec.title]),
    ]),
    el("div", { class: "form-grid" }, body),
    el("div", { class: "btn-row", style: "margin-top:4px" }, [btn]),
  ]);
}

function setStatus(txt, spin) {
  const s = document.getElementById("scan-status"); if (!s) return;
  clear(s);
  if (spin) s.append(el("span", { class: "spin", style: "margin-right:6px;vertical-align:middle" }));
  if (txt) s.append(document.createTextNode(txt));
}

async function trackJob(res, spec) {
  const jobId = res.job_id ?? res.id ?? res.jobId;
  if (jobId == null) { setStatus("", false); renderFindings(res.result ?? res, spec); return; }
  try {
    const job = await pollJob(jobId, (j) => {
      if (j.progress != null) setStatus(`${spec.title}, ${j.progress}%`, true);
    });
    setStatus("", false);
    renderFindings(job.result || job, spec);
  } catch (e) {
    setStatus("", false);
    renderNotice(e, `${spec.title}: scanner module not loaded yet`);
  }
}

function renderFindings(result, spec) {
  const host = document.getElementById("scan-results");
  clear(host);
  let findings = Array.isArray(result) ? result
    : result.findings || result.results || result.vulns || [];
  if (!Array.isArray(findings) || !findings.length) {
    host.append(el("div", { class: "empty", text: `${spec.title}: no findings` }));
    return;
  }
  host.append(el("div", { class: "muted small", style: "margin-bottom:8px",
    text: `${findings.length} finding(s) from ${spec.title}` }));
  const rows = findings.map((f) => {
    const sev = (f.severity || f.sev || "info").toLowerCase();
    const target = f.target || f.url || f.host || "";
    const title = f.title || f.name || f.type || "finding";
    const snippet = f.snippet || f.evidence || f.detail || f.description || "";
    return el("tr", {}, [
      el("td", {}, el("span", { class: sevClass(sev), text: sev })),
      el("td", { text: title }),
      el("td", { class: "mono small", text: target }),
      el("td", { class: "mono small", text: typeof snippet === "string" ? snippet.slice(0, 120) : "" }),
      el("td", {}, el("button", { class: "btn btn-sm", text: "Mark",
        onclick: async (e) => {
          e.target.disabled = true;
          try {
            await markFinding({ target, kind: spec.name, source: spec.name, severity: sev, title,
              note: typeof snippet === "string" ? snippet.slice(0, 200) : "" });
            e.target.textContent = "✓";
          } catch (err) { e.target.disabled = false; toast("Mark failed: " + err.message, "err"); }
        } })),
    ]);
  });
  host.append(el("table", { class: "tbl" }, [
    el("thead", {}, el("tr", {}, ["severity", "title", "target", "snippet", ""].map((x) => el("th", { text: x })))),
    el("tbody", {}, rows),
  ]));
}

function renderNotice(e, missingMsg) {
  const host = document.getElementById("scan-results");
  clear(host);
  host.append(el("div", {
    class: "notice " + (isModuleMissing(e) ? "notice-warn" : "notice-err"),
    text: isModuleMissing(e) ? missingMsg : "request failed: " + (e.message || e),
  }));
}
