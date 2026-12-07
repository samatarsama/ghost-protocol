/* Versions tab, detect what a target runs, map each versioned component to
   CVEs, and grade the target A–F by its worst CVSS score.
   POST /api/versions/scan (job) · POST /api/versions/lookup · GET /api/versions/fingerprints */

import { apiGet, apiPost, el, clear, toast, pollJob, markFinding, sevClass, isModuleMissing } from "/app.js";

const SOURCE = "versions";

const GRADE_COLOR = {
  A: "var(--green)", B: "#8fbf3f", C: "var(--amber)",
  D: "var(--sev-high)", E: "#f0623d", F: "var(--red)",
};
const GRADE_TEXT = {
  A: "no known CVEs above low", B: "medium (4.0–4.9)", C: "medium (5.0–6.9)",
  D: "high (7.0–7.9)", E: "high (8.0–8.9)", F: "critical (9.0+)",
};

const CSS = `
.ver-grade { display:flex; align-items:center; gap:18px; flex-wrap:wrap; }
.ver-letter { width:84px; height:84px; border-radius:14px; display:flex; align-items:center; justify-content:center;
  font-size:54px; font-weight:700; line-height:1; color:#fff; flex-shrink:0; }
.ver-letter.sm { width:26px; height:26px; border-radius:6px; font-size:15px; }
.ver-facts { display:flex; flex-direction:column; gap:4px; min-width:0; }
.ver-facts .big { font-size:14px; font-weight:600; }
.ver-counts { display:flex; gap:6px; flex-wrap:wrap; margin-top:2px; }
.ver-comp { border:1px solid var(--border-soft); border-radius:var(--radius-sm); margin-top:8px; background:var(--panel); }
.ver-comp > summary { list-style:none; cursor:pointer; padding:9px 11px; display:flex; align-items:center; gap:10px; flex-wrap:wrap; }
.ver-comp > summary::-webkit-details-marker { display:none; }
.ver-comp > summary:hover { background:var(--panel-alt); }
.ver-comp .name { font-weight:600; }
.ver-comp .ver { font-family:var(--mono); font-size:12px; color:var(--fg-dim); }
.ver-comp .grow { flex:1; min-width:8px; }
.ver-comp .body { padding:4px 11px 11px; border-top:1px solid var(--border-soft); }
.ver-ev { font-family:var(--mono); font-size:11.5px; color:var(--fg-dim); word-break:break-all; margin:8px 0; }
.ver-cve { display:grid; grid-template-columns:128px 132px 1fr auto; gap:10px; align-items:center;
  padding:7px 0; border-bottom:1px solid var(--border-soft); font-size:12.5px; }
.ver-cve:last-child { border-bottom:0; }
.ver-cve .desc { color:var(--fg-dim); min-width:0; overflow-wrap:anywhere; }
.ver-bar { display:flex; align-items:center; gap:7px; }
.ver-bar .track { flex:1; height:6px; border-radius:3px; background:var(--border); overflow:hidden; }
.ver-bar .fill { height:100%; border-radius:3px; }
.ver-bar .num { font-family:var(--mono); font-size:12px; width:28px; text-align:right; }
.ver-tag { font-size:10.5px; padding:1px 6px; border-radius:4px; border:1px solid var(--border); color:var(--fg-muted); }
@media (max-width: 800px) { .ver-cve { grid-template-columns:1fr 1fr; } .ver-cve .desc { grid-column:1 / -1; } }
`;

function ensureStyle() {
  if (document.getElementById("ver-style")) return;
  document.head.append(el("style", { id: "ver-style", text: CSS }));
}

const scoreOf = (cve) => (cve.cvss && typeof cve.cvss.baseScore === "number" ? cve.cvss.baseScore : null);
function sevOf(score) {
  if (score == null || score === 0) return "info";
  return score < 4 ? "low" : score < 7 ? "medium" : score < 9 ? "high" : "critical";
}
function gradeOf(score) {
  if (score == null || score < 4) return "A";
  return score < 5 ? "B" : score < 7 ? "C" : score < 8 ? "D" : score < 9 ? "E" : "F";
}

function letter(grade, small) {
  return el("span", { class: "ver-letter" + (small ? " sm" : ""), title: `grade ${grade}: ${GRADE_TEXT[grade] || ""}`,
    style: `background:${GRADE_COLOR[grade] || "var(--sev-info)"}`, text: grade || "?" });
}

function scoreBar(score) {
  const sev = sevOf(score);
  return el("div", { class: "ver-bar", title: score == null ? "no CVSS score" : `CVSS ${score} (${sev})` }, [
    el("div", { class: "track" }, el("div", { class: "fill",
      style: `width:${score == null ? 0 : score * 10}%;background:var(--sev-${sev})` })),
    el("span", { class: "num", text: score == null ? "-" : score.toFixed(1) }),
  ]);
}

/** Message for a failed request, in the same shapes the other tabs use. */
function notice(e, what) {
  if (isModuleMissing(e))
    return el("div", { class: "notice notice-warn", text: `${what}: versions module not loaded yet` });
  const body = e.body && typeof e.body === "object" ? e.body : null;
  if (e.status === 403 && body && body.error === "out_of_scope") {
    return el("div", { class: "notice notice-err" }, [
      el("span", { class: "scope-violation", text: "out of scope" }),
      el("span", { text: body.detail || "target is not in the loaded scope" }),
      el("a", { href: "#scope", text: "open Scope" }),
    ]);
  }
  const detail = body ? (body.detail || JSON.stringify(body)) : (e.job && e.job.error) || e.message || String(e);
  return el("div", { class: "notice notice-err", text: `${what} failed: ${String(detail).split("\n")[0]}` });
}

function markButton(payload, label = "Mark") {
  return el("button", { class: "btn btn-sm", text: label, title: "Mark for deeper testing",
    onclick: async (ev) => {
      ev.preventDefault(); ev.stopPropagation();
      const btn = ev.currentTarget;
      btn.disabled = true;
      try { await markFinding(payload); btn.textContent = "✓ marked"; }
      catch (err) { btn.disabled = false; toast("Mark failed: " + err.message, "err"); }
    } });
}

function cveRow(cve, mark) {
  const score = scoreOf(cve);
  const tags = [];
  if (cve.cvss && cve.cvss.version) tags.push(el("span", { class: "ver-tag", text: "v" + cve.cvss.version }));
  if (cve.source === "fallback") tags.push(el("span", { class: "ver-tag", text: "offline index" }));
  if (cve.version_unconfirmed) tags.push(el("span", { class: "ver-tag", text: "version unconfirmed" }));
  return el("div", { class: "ver-cve" }, [
    el("a", { class: "mono", href: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.id)}`,
      target: "_blank", rel: "noopener", text: cve.id }),
    scoreBar(score),
    el("div", { class: "desc" }, [
      el("div", { text: cve.description || "" }),
      el("div", { class: "muted small", style: "margin-top:3px;display:flex;gap:6px;flex-wrap:wrap;align-items:center" }, [
        ...tags,
        cve.cwe && cve.cwe.length ? el("span", { text: cve.cwe.join(", ") }) : null,
        cve.published ? el("span", { text: "published " + String(cve.published).slice(0, 10) }) : null,
        cve.note ? el("span", { text: "note: " + cve.note }) : null,
      ]),
    ]),
    mark ? markButton(mark(cve, score)) : el("span"),
  ]);
}

function cveList(cves, mark) {
  if (!cves.length) return el("div", { class: "muted small", text: "no CVEs matched" });
  return el("div", {}, cves.map((c) => cveRow(c, mark)));
}

/* ------------------------------------------------------------------ scan */

function componentRow(comp, url, open) {
  const cves = comp.cves || [];
  const worst = comp.grade ? comp.grade.worst : null;
  const target = `${url} component:${comp.vendor || "?"}/${comp.product}:${comp.version || "*"}`;
  const label = `${comp.product} ${comp.version || "(version unknown)"}`;
  const lookupNote =
    comp.cve_source === "skipped" ? `CVE lookup skipped: ${comp.cve_error}` :
    comp.cve_source === "error" ? `CVE lookup failed: ${comp.cve_error}` :
    comp.cve_source === "fallback" ? "NVD unreachable, matched against the bundled offline index only" :
    comp.cve_source === "cache" ? "from the local NVD cache (≤ 24 h old)" :
    comp.cve_total > cves.length ? `showing ${cves.length} of ${comp.cve_total} NVD results` : "from NVD";
  const markCve = (cve, score) => ({
    target, kind: SOURCE, source: SOURCE, severity: sevOf(score),
    title: `${cve.id} in ${label}` + (score != null ? ` (CVSS ${score})` : ""),
    note: (cve.description || "").slice(0, 200),
  });
  return el("details", { class: "ver-comp", open: open ? "" : null }, [
    el("summary", {}, [
      letter(comp.grade ? comp.grade.grade : gradeOf(worst), true),
      el("span", { class: "name", text: comp.product }),
      el("span", { class: "ver", text: comp.version || "version unknown" }),
      el("span", { class: "ver-tag", text: comp.source }),
      el("span", { class: "ver-tag", text: comp.confidence + " confidence" }),
      el("span", { class: "grow" }),
      cves.length ? el("span", { class: sevClass(sevOf(worst)), text: `${cves.length} CVE${cves.length > 1 ? "s" : ""}` })
                  : el("span", { class: "muted small", text: comp.cve_source === "skipped" ? "not looked up" : "no CVEs" }),
      markButton({ target, kind: SOURCE, source: SOURCE, severity: "info",
        title: `Version disclosed: ${label}`, note: comp.evidence || "" }, "Mark component"),
    ]),
    el("div", { class: "body" }, [
      el("div", { class: "ver-ev", text: comp.evidence || "" }),
      el("div", { class: "muted small", style: "margin-bottom:6px" },
        [comp.cpe ? comp.cpe + " · " : "", lookupNote, comp.note ? " · " + comp.note : ""].join("")),
      cveList(cves, markCve),
    ]),
  ]);
}

function renderScan(host, result) {
  clear(host);
  const grade = result.grade || {};
  const comps = result.components || [];
  const counts = grade.by_severity || {};
  const versioned = comps.filter((c) => c.version).length;
  host.append(el("div", { class: "ver-grade" }, [
    letter(grade.grade || "A"),
    el("div", { class: "ver-facts" }, [
      el("div", { class: "big", text: grade.count
        ? `Grade ${grade.grade}, worst CVSS ${grade.worst}, average ${grade.average} over ${grade.count} CVE(s)`
        : `Grade ${grade.grade || "A"}, no known CVEs matched` }),
      el("div", { class: "muted small mono", text: result.final_url || result.url }),
      el("div", { class: "muted small", text:
        `${comps.length} component(s) detected, ${versioned} with a version · ${result.probed || 0} request(s)` +
        (result.finding_count ? ` · ${result.pushed}/${result.finding_count} finding(s) sent to Reports` : "") }),
      el("div", { class: "ver-counts" }, ["critical", "high", "medium", "low"].filter((s) => counts[s])
        .map((s) => el("span", { class: sevClass(s), text: `${counts[s]} ${s}` }))),
    ]),
  ]));
  if (!grade.count) host.append(el("div", { class: "notice notice-info", style: "margin-top:10px",
    text: "An A here means nothing known was matched for the versions we could see, not that the target was verified clean." }));
  if (result.cve_fallback_used) host.append(el("div", { class: "notice notice-warn", style: "margin-top:10px",
    text: "NVD could not be reached. CVEs come from the small bundled offline index, so this grade is a lower bound." }));
  if (result.push_error && result.cached) host.append(el("div", { class: "notice notice-warn", style: "margin-top:10px",
    text: `${result.cached} finding(s) were not accepted by Reports and were written to the pending cache.` }));
  if (result.status == null) host.append(el("div", { class: "notice notice-err", style: "margin-top:10px",
    text: "The target did not answer: " + ((result.errors && result.errors[0] && result.errors[0].error) || "no response") }));

  if (!comps.length) {
    host.append(el("div", { class: "empty", style: "margin-top:12px", text: "no product or version was identified" }));
    return;
  }
  comps.forEach((c, i) => host.append(componentRow(c, result.url, i === 0 && (c.cves || []).length > 0)));
}

/* ---------------------------------------------------------------- render */

export async function renderVersions(view) {
  ensureStyle();
  const known = el("span", { class: "sub", text: "detect versions, map to CVEs, grade by CVSS" });
  view.append(el("div", { class: "page-head" }, [el("h1", { text: "Versions" }), known]));

  // --- scan panel
  const urlIn = el("input", { type: "text", class: "mono", placeholder: "http://127.0.0.1:8080/", "aria-label": "target URL" });
  const scanBtn = el("button", { class: "btn btn-primary", text: "Scan" });
  const status = el("span", { class: "muted small" });
  const results = el("div", {}, el("div", { class: "empty", text: "scan a URL to see what it runs" }));
  const setStatus = (txt) => {
    clear(status);
    if (txt) status.append(el("span", { class: "spin", style: "margin-right:6px;vertical-align:middle" }), txt);
  };
  let alive = true;

  async function scan() {
    const url = urlIn.value.trim();
    if (!url) { toast("target URL is required", "err"); return; }
    scanBtn.disabled = true;
    setStatus("submitting…");
    try {
      const res = await apiPost("/api/versions/scan", { url });
      setStatus("fetching pages and looking up CVEs…");
      const job = await pollJob(res.job_id);
      if (alive) renderScan(results, job.result || {});
    } catch (e) {
      if (alive) { clear(results); results.append(notice(e, "Scan")); }
    } finally {
      scanBtn.disabled = false;
      setStatus("");
    }
  }
  scanBtn.addEventListener("click", scan);
  urlIn.addEventListener("keydown", (e) => { if (e.key === "Enter") scan(); });

  view.append(el("div", { class: "panel" }, [
    el("div", { class: "row-between" }, [el("h2", { text: "Version scan" }), status]),
    el("div", { class: "panel-sub", text: "GETs the page plus a short list of well-known paths on the same origin. The URL must be in scope." }),
    el("div", { class: "form-row", style: "display:flex;gap:8px;align-items:flex-end" }, [
      el("label", { class: "fld", style: "flex:1" }, [el("span", { class: "req", text: "target URL" }), urlIn]),
      scanBtn,
    ]),
  ]));
  view.append(el("div", { class: "panel" }, [el("h2", { text: "Results" }), results]));

  // --- ad-hoc CVE lookup
  const pIn = el("input", { type: "text", class: "mono", placeholder: "apache" });
  const vIn = el("input", { type: "text", class: "mono", placeholder: "apache" });
  const verIn = el("input", { type: "text", class: "mono", placeholder: "2.4.49" });
  const lookBtn = el("button", { class: "btn btn-primary btn-sm", text: "Look up" });
  const lookOut = el("div", { style: "margin-top:10px" });

  async function lookup() {
    const product = pIn.value.trim();
    if (!product) { toast("product is required", "err"); return; }
    lookBtn.disabled = true;
    clear(lookOut);
    lookOut.append(el("div", { class: "muted small" }, [el("span", { class: "spin", style: "margin-right:6px;vertical-align:middle" }), "querying…"]));
    try {
      const res = await apiPost("/api/versions/lookup",
        { product, vendor: vIn.value.trim(), version: verIn.value.trim() || null });
      if (!alive) return;
      clear(lookOut);
      const g = res.grade || {};
      lookOut.append(el("div", { style: "display:flex;align-items:center;gap:10px;margin-bottom:6px;flex-wrap:wrap" }, [
        letter(g.grade || "A", true),
        el("span", { class: "mono small", text: res.cpe }),
        el("span", { class: "muted small", text:
          `${res.count} CVE(s)` + (res.total > res.count ? ` of ${res.total}` : "") + ` · source: ${res.source}` }),
      ]));
      if (res.source === "fallback") lookOut.append(el("div", { class: "notice notice-warn", style: "margin-bottom:6px",
        text: "NVD could not be reached; this is the bundled offline index only." }));
      lookOut.append(cveList(res.cves || [], null));
    } catch (e) {
      if (alive) { clear(lookOut); lookOut.append(notice(e, "Lookup")); }
    } finally { lookBtn.disabled = false; }
  }
  lookBtn.addEventListener("click", lookup);
  for (const input of [pIn, vIn, verIn]) input.addEventListener("keydown", (e) => { if (e.key === "Enter") lookup(); });

  view.append(el("div", { class: "panel" }, [
    el("h2", { text: "CVE lookup" }),
    el("div", { class: "panel-sub", text: "Query by product, vendor and version without scanning anything." }),
    el("div", { class: "form-row", style: "display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap" }, [
      el("label", { class: "fld" }, [el("span", { class: "req", text: "product" }), pIn]),
      el("label", { class: "fld" }, [el("span", { text: "vendor" }), vIn]),
      el("label", { class: "fld" }, [el("span", { text: "version" }), verIn]),
      lookBtn,
    ]),
    lookOut,
  ]));

  apiGet("/api/versions/fingerprints").then((fp) => {
    if (alive) known.textContent = `fingerprints for ${fp.product_count} products · ${fp.fallback_cves} CVEs in the offline index`;
  }).catch(() => {});

  return () => { alive = false; };
}
