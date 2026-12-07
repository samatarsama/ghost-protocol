/* Recon tab, subdomain enumeration (subdork) + Shodan lookup.
   Submits to POST /api/recon/subdomains and /api/recon/shodan, polls the job,
   renders results with per-row "Mark for deeper testing". */

import { apiPost, el, clear, state, toast, pollJob, markFinding, isModuleMissing } from "/app.js";

/* Mirrors subdork.py SOURCES. */
const SOURCES = ["crtsh", "certspotter", "hackertarget", "otx", "urlscan", "rapiddns", "wayback"];

export async function renderRecon(view) {
  view.append(el("div", { class: "page-head" }, [
    el("h1", { text: "Recon" }),
    el("span", { class: "sub", text: "subdomains · dorks · Shodan" }),
  ]));

  view.append(el("div", { class: "grid grid-2" }, [buildSubdomainForm(), buildShodanForm()]));

  view.append(el("div", { class: "panel" }, [
    el("div", { class: "row-between" }, [
      el("h2", { text: "Results" }),
      el("span", { class: "muted small", id: "recon-status", text: "" }),
    ]),
    el("div", { id: "recon-results" }, el("div", { class: "empty", text: "run a lookup to see results" })),
  ]));
}

/* ------------------------------------------------------- subdomains form */
function buildSubdomainForm() {
  const domain = el("input", { type: "text", class: "mono", placeholder: "example.com", id: "rc-domain" });
  const brute  = el("input", { type: "checkbox", id: "rc-brute" });
  const resolve = el("input", { type: "checkbox", id: "rc-resolve", checked: true });
  const sourceChips = el("div", { class: "chip-set" }, SOURCES.map((s) => {
    const c = el("span", { class: "chip on", dataset: { src: s }, text: s,
      onclick: () => c.classList.toggle("on") });
    return c;
  }));

  const btn = el("button", { class: "btn btn-primary", text: "Run subdomain recon", onclick: run });

  async function run() {
    const d = domain.value.trim();
    if (!d) { toast("Enter a target domain", "err"); return; }
    const sources = [...sourceChips.querySelectorAll(".chip.on")].map((c) => c.dataset.src);
    btn.disabled = true;
    const body = { domain: d, sources, brute: brute.checked, resolve: resolve.checked };
    try {
      const res = await apiPost("/api/recon/subdomains", body);
      await trackJob(res, `subdomains for ${d}`, (job) => renderSubResults(job, d));
    } catch (e) {
      handleErr(e, "recon module not loaded yet");
    } finally { btn.disabled = false; }
  }

  return el("div", { class: "panel" }, [
    el("h2", { text: "Subdomain enumeration" }),
    el("div", { class: "form-grid" }, [
      el("label", { class: "fld" }, [el("span", { class: "req", text: "target domain" }), domain]),
      el("div", {}, [
        el("span", { class: "muted small", text: "sources (subdork)" }),
        el("div", { style: "margin-top:5px" }, sourceChips),
      ]),
      el("div", { class: "btn-row" }, [
        el("label", { class: "check" }, [brute, el("span", { text: "brute force (active DNS)" })]),
        el("label", { class: "check" }, [resolve, el("span", { text: "resolve IPs" })]),
      ]),
      btn,
    ]),
  ]);
}

/* ------------------------------------------------------------ shodan form */
function buildShodanForm() {
  const target = el("input", { type: "text", class: "mono", placeholder: "host or IP, e.g. 1.2.3.4", id: "rc-shodan" });
  const btn = el("button", { class: "btn btn-primary", text: "Run Shodan lookup", onclick: run });

  async function run() {
    const t = target.value.trim();
    if (!t) { toast("Enter a host or IP", "err"); return; }
    btn.disabled = true;
    try {
      const res = await apiPost("/api/recon/shodan", { target: t });
      await trackJob(res, `shodan ${t}`, (job) => renderShodanResults(job, t));
    } catch (e) {
      handleErr(e, "recon module not loaded yet");
    } finally { btn.disabled = false; }
  }

  return el("div", { class: "panel" }, [
    el("h2", { text: "Shodan lookup" }),
    el("div", { class: "panel-sub", text: "look up open ports & services for a host or IP" }),
    el("div", { class: "form-grid" }, [
      el("label", { class: "fld" }, [el("span", { class: "req", text: "host / IP" }), target]),
      btn,
    ]),
  ]);
}

/* ------------------------------------------------------ job tracking + UI */
function setStatus(txt, spin) {
  const s = document.getElementById("recon-status");
  if (!s) return;
  clear(s);
  if (spin) s.append(el("span", { class: "spin", style: "margin-right:6px;vertical-align:middle" }));
  s.append(document.createTextNode(txt));
}

/** Accepts either a direct result object or a {job_id}/{id} handle. */
async function trackJob(res, label, render) {
  const jobId = res.job_id ?? res.id ?? res.jobId;
  if (jobId == null) {        // synchronous result
    setStatus(`${label}, done`, false);
    render({ status: "done", result: res.result ?? res });
    return;
  }
  setStatus(`${label}, running (job ${jobId})`, true);
  try {
    const job = await pollJob(jobId, (j) => {
      if (j.progress != null) setStatus(`${label}, ${j.progress}% (job ${jobId})`, true);
    });
    setStatus(`${label}, done`, false);
    render(job);
  } catch (e) {
    setStatus(`${label}, ${isModuleMissing(e) ? "module not loaded" : "failed"}`, false);
    handleErr(e, "recon module not loaded yet");
  }
}

function resultsHost() {
  const host = document.getElementById("recon-results");
  clear(host);
  return host;
}

function markBtn(target, kind, note) {
  return el("button", { class: "btn btn-sm", text: "Mark for deeper testing",
    onclick: async (e) => {
      e.target.disabled = true;
      try { await markFinding({ target, kind, note, source: "recon" }); e.target.textContent = "✓ marked"; }
      catch (err) { e.target.disabled = false; toast("Mark failed: " + err.message, "err"); }
    } });
}

function renderSubResults(job, domain) {
  const host = resultsHost();
  const result = job.result || job;
  // Normalize: {subdomains:[{host, ips, sources}]} or {found:{host:[sources]}}
  let rows = [];
  if (Array.isArray(result.subdomains)) rows = result.subdomains;
  else if (Array.isArray(result)) rows = result;
  else if (result.found && typeof result.found === "object")
    rows = Object.entries(result.found).map(([h, srcs]) => ({ host: h, sources: srcs }));

  if (!rows.length) { host.append(el("div", { class: "empty", text: "no subdomains found" })); return; }

  host.append(el("div", { class: "muted small", style: "margin-bottom:8px",
    text: `${rows.length} subdomains for ${domain}` }));
  const body = rows.map((r) => {
    const h = r.host || r.name || r.subdomain || "";
    const ips = [].concat(r.ips || r.ip || []).join(", ");
    const srcs = [].concat(r.sources || r.source || []).join(", ");
    return el("tr", {}, [
      el("td", { class: "mono", text: h }),
      el("td", { class: "mono small", text: ips || "-" }),
      el("td", { class: "small muted", text: srcs || "-" }),
      el("td", {}, markBtn(h, "subdomain", `found via ${srcs}`)),
    ]);
  });
  host.append(el("table", { class: "tbl" }, [
    el("thead", {}, el("tr", {}, ["host", "ip(s)", "sources", ""].map((x) => el("th", { text: x })))),
    el("tbody", {}, body),
  ]));
}

function renderShodanResults(job, target) {
  const host = resultsHost();
  const result = job.result || job;
  const services = result.services || result.data || result.ports || [];
  host.append(el("div", { class: "muted small", style: "margin-bottom:8px", text: `Shodan: ${target}` }));
  if (Array.isArray(services) && services.length && typeof services[0] === "object") {
    const body = services.map((s) => el("tr", {}, [
      el("td", { class: "mono", text: s.port ?? s.portnum ?? "-" }),
      el("td", { class: "mono small", text: s.transport || s.proto || "tcp" }),
      el("td", { text: s.product || s.service || s.module || "-" }),
      el("td", { class: "small muted", text: s.version || "" }),
      el("td", {}, markBtn(`${target}:${s.port ?? ""}`, "service", s.product || "")),
    ]));
    host.append(el("table", { class: "tbl" }, [
      el("thead", {}, el("tr", {}, ["port", "transport", "product", "version", ""].map((x) => el("th", { text: x })))),
      el("tbody", {}, body),
    ]));
  } else {
    host.append(el("div", { class: "pre-panel", text: JSON.stringify(result, null, 2) }));
    host.append(el("div", { style: "margin-top:8px" }, markBtn(target, "host", "shodan result")));
  }
}

function handleErr(e, missingMsg) {
  const host = resultsHost();
  host.append(el("div", {
    class: "notice " + (isModuleMissing(e) ? "notice-warn" : "notice-err"),
    text: isModuleMissing(e) ? missingMsg : "request failed: " + (e.message || e),
  }));
}
