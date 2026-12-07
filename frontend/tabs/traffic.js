/* Traffic tab, audit log of every HTTP request made through an instrumented
   client (GET /api/audit/traffic). Filter bar, auto-refresh every 10s while the
   tab is visible, click a row for the full (redacted) record.

   This file also hosts the shared log-viewer used by the Commands and LLM
   Records tabs (createLogView + small formatting helpers + the .aud-* CSS),
   so the three audit tabs look and behave the same. */

import { apiGet, el, clear, toast, isModuleMissing, API_BASE } from "/app.js";

/* ------------------------------------------------------------------ styles */

const AUD_CSS = `
.aud-bar { display:flex; flex-wrap:wrap; gap:10px; align-items:flex-end; }
.aud-bar label.fld { min-width:130px; }
.aud-bar label.fld.aud-grow { flex:1; min-width:200px; }
.aud-bar .aud-live { margin-left:auto; display:flex; align-items:center; gap:10px; padding-bottom:6px; }
.aud-stats { display:flex; flex-wrap:wrap; gap:8px; margin:12px 0 0; }
.aud-stat { display:inline-flex; align-items:baseline; gap:6px; padding:3px 9px; border-radius:999px;
  background:var(--panel-alt); border:1px solid var(--border); font-size:11.5px; color:var(--fg-dim); }
.aud-stat b { font-family:var(--mono); font-weight:600; color:var(--fg); }
.aud-stat.aud-warn b { color:var(--amber); } .aud-stat.aud-bad b { color:var(--red); }
.aud-tablewrap { overflow-x:auto; }
.aud-table { width:100%; border-collapse:collapse; font-size:12.5px; }
.aud-table td { white-space:nowrap; vertical-align:middle; }
.aud-table tbody tr { cursor:pointer; }
.aud-table tbody tr.aud-sel { background:var(--accent-dim); }
.aud-table tbody tr:focus-visible { outline:2px solid var(--focus); outline-offset:-2px; }
.aud-table td.aud-clip { max-width:380px; overflow:hidden; text-overflow:ellipsis; }
.aud-table td.aud-clip-sm { max-width:220px; overflow:hidden; text-overflow:ellipsis; }
.aud-table td.aud-num { text-align:right; font-family:var(--mono); font-variant-numeric:tabular-nums; }
.aud-table th.aud-num { text-align:right; }
.aud-time { font-family:var(--mono); font-size:11.5px; color:var(--fg-dim); }
.aud-badge { display:inline-block; font-family:var(--mono); font-size:11px; font-weight:600; padding:1px 7px;
  border-radius:4px; border:1px solid var(--border); background:var(--panel-alt); color:var(--fg-dim); }
.aud-badge.aud-ok   { color:var(--green); background:var(--green-bg); border-color:rgba(63,185,80,.3); }
.aud-badge.aud-info { color:var(--accent); background:var(--accent-dim); border-color:var(--accent); }
.aud-badge.aud-warn { color:var(--amber); background:var(--amber-bg); border-color:rgba(210,153,34,.3); }
.aud-badge.aud-bad  { color:var(--red); background:var(--red-bg); border-color:rgba(248,81,73,.35); }
.aud-badge.aud-ai   { color:var(--violet); background:var(--violet-bg); border-color:rgba(163,113,247,.35); }
.aud-mismatch { color:var(--red); font-weight:700; margin-left:5px; cursor:help; }
.aud-foot { display:flex; align-items:center; justify-content:space-between; gap:10px; margin-top:10px; }
.aud-drawer { position:fixed; top:var(--topbar-h); right:0; bottom:0; width:min(520px, 100vw); z-index:40;
  background:var(--panel); border-left:1px solid var(--border); box-shadow:-10px 0 28px rgba(0,0,0,.35);
  display:flex; flex-direction:column; }
body.bypass-on .aud-drawer { top:calc(var(--topbar-h) + 44px); }
.aud-drawer-head { display:flex; align-items:center; justify-content:space-between; gap:10px;
  padding:10px 14px; border-bottom:1px solid var(--border); }
.aud-drawer-head h2 { margin:0; font-size:13.5px; font-weight:600; }
.aud-drawer-body { padding:14px; overflow-y:auto; display:flex; flex-direction:column; gap:14px; }
.aud-kv { display:grid; grid-template-columns:max-content 1fr; gap:5px 14px; margin:0; font-size:12.5px; }
.aud-kv dt { color:var(--fg-muted); font-size:11px; text-transform:uppercase; letter-spacing:.4px; padding-top:1px; }
.aud-kv dd { margin:0; font-family:var(--mono); font-size:12px; overflow-wrap:anywhere; }
.aud-sec-head { display:flex; align-items:center; justify-content:space-between; gap:8px; margin-bottom:5px; }
.aud-sec-head h3 { margin:0; font-size:11px; font-weight:600; text-transform:uppercase; letter-spacing:.4px; color:var(--fg-muted); }
.aud-pre { margin:0; padding:9px 11px; background:var(--bg); border:1px solid var(--border-soft);
  border-radius:var(--radius-sm); font-family:var(--mono); font-size:12px; line-height:1.5;
  white-space:pre-wrap; overflow-wrap:anywhere; max-height:340px; overflow:auto; }
.aud-redacted { color:var(--amber); }
.aud-note { color:var(--fg-muted); font-size:11.5px; }
`;

export function injectAuditCss() {
  if (document.getElementById("aud-css")) return;
  document.head.append(el("style", { id: "aud-css", text: AUD_CSS }));
}

/* ----------------------------------------------------------------- helpers */

export function fmtBytes(n) {
  if (n == null) return "-";
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} kB`;
  return `${(n / 1048576).toFixed(1)} MB`;
}
export function fmtDur(ms) {
  if (ms == null) return "-";
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(ms < 10000 ? 2 : 1)} s`;
}
export function fmtNum(n) { return n == null ? "-" : Number(n).toLocaleString(); }

/** Compact local time: HH:MM:SS today, "Mon D HH:MM:SS" otherwise. */
export function fmtClock(at) {
  const d = new Date(at);
  if (isNaN(d)) return String(at ?? "-");
  const time = d.toLocaleTimeString([], { hour12: false });
  return d.toDateString() === new Date().toDateString()
    ? time : `${d.toLocaleDateString([], { month: "short", day: "numeric" })} ${time}`;
}

export async function copyText(text, what = "Copied") {
  try {
    await navigator.clipboard.writeText(String(text ?? ""));
    toast(`${what} to clipboard`, "ok", 1600);
  } catch {
    toast("Clipboard unavailable, select the text and copy manually", "err");
  }
}

export function badge(text, kind = "") {
  return el("span", { class: "aud-badge" + (kind ? ` aud-${kind}` : ""), text });
}

/** <dl> of label/value rows; null values are skipped. Values may be nodes. */
export function kv(rows) {
  const dl = el("dl", { class: "aud-kv" });
  for (const [k, v] of rows) {
    if (v == null || v === "") continue;
    dl.append(el("dt", { text: k }), el("dd", {}, v.nodeType ? v : String(v)));
  }
  return dl;
}

/** Titled <pre> block with an optional copy button. `<redacted…>` markers are highlighted. */
export function block(title, text, { copy = true, note = "" } = {}) {
  const pre = el("pre", { class: "aud-pre" });
  const s = String(text ?? "");
  let last = 0;
  for (const m of s.matchAll(/<redacted(?::\d+ bytes)?>|… \(truncated\)/g)) {
    pre.append(s.slice(last, m.index), el("span", { class: "aud-redacted", text: m[0] }));
    last = m.index + m[0].length;
  }
  pre.append(s.slice(last));
  return el("section", {}, [
    el("div", { class: "aud-sec-head" }, [
      el("h3", { text: title }),
      el("span", { class: "btn-row" }, [
        note ? el("span", { class: "aud-note", text: note }) : null,
        copy ? el("button", { class: "btn btn-sm", type: "button", text: "Copy",
          onclick: () => copyText(s, title) }) : null,
      ]),
    ]),
    pre,
  ]);
}

export const TIME_FILTER = {
  key: "since", label: "time range", type: "select", value: "24h",
  options: [["1h", "last hour"], ["24h", "last 24 h"], ["", "all time"]],
};

/* --------------------------------------------------------- shared log view */

/**
 * Build a log-viewer page into `view`. Returns a cleanup function for the router.
 * cfg: { stream, title, sub, columns:[{label, num?, cell(rec)}], filters:[…],
 *        stats(stats, records) -> [[label, value, kind?]], detailTitle(rec),
 *        detail(rec) -> [nodes], empty }
 * filter: { key, label, type:"select"|"text", value?, options?:[[v,label]], grow?,
 *           placeholder?, dynamic?(stats) -> [values] }
 */
export function createLogView(view, cfg) {
  injectAuditCss();
  const PAGE = 200;
  const st = { limit: PAGE, records: [], total: 0, selected: null, seq: 0, live: true, timer: null };
  const filters = {};
  const inputs = {};

  /* --- head: title + export --- */
  const exportHref = (fmt) => {
    const p = new URLSearchParams({ stream: cfg.stream, format: fmt });
    if (filters.since) p.set("since", filters.since);
    return `${API_BASE}/api/audit/export?${p}`;
  };
  const exJsonl = el("a", { class: "btn btn-sm", target: "_blank", rel: "noopener", text: "JSONL" });
  const exCsv = el("a", { class: "btn btn-sm", target: "_blank", rel: "noopener", text: "CSV" });
  const syncExport = () => { exJsonl.href = exportHref("jsonl"); exCsv.href = exportHref("csv"); };
  view.append(el("div", { class: "page-head" }, [
    el("div", {}, [el("h1", { text: cfg.title }), el("span", { class: "sub", text: cfg.sub })]),
    el("div", { class: "btn-row" }, [
      el("span", { class: "muted small", style: "align-self:center", text: "export:" }), exJsonl, exCsv,
    ]),
  ]));

  /* --- filter bar --- */
  let debounce = null;
  const onFilter = (immediate) => {
    for (const f of cfg.filters) filters[f.key] = inputs[f.key].value.trim();
    st.limit = PAGE;
    syncExport();
    clearTimeout(debounce);
    debounce = setTimeout(() => load(), immediate ? 0 : 300);
  };
  const setOptions = (f, extra = []) => {
    const sel = inputs[f.key];
    const current = sel.value;
    const known = new Set(f.options.map(([v]) => v));
    const opts = [...f.options, ...extra.filter((v) => v && !known.has(v)).sort().map((v) => [v, v])];
    if (sel.options.length === opts.length) return;
    clear(sel);
    for (const [v, label] of opts) sel.append(el("option", { value: v, text: label }));
    sel.value = current;
  };
  const bar = el("div", { class: "aud-bar" });
  for (const f of cfg.filters) {
    let input;
    if (f.type === "select") {
      input = el("select", { onchange: () => onFilter(true) });
      inputs[f.key] = input;
      for (const [v, label] of f.options) input.append(el("option", { value: v, text: label }));
      input.value = f.value ?? "";
    } else {
      input = el("input", { type: "search", class: "mono", placeholder: f.placeholder || "",
        oninput: () => onFilter(false) });
      inputs[f.key] = input;
    }
    filters[f.key] = input.value;
    bar.append(el("label", { class: "fld" + (f.grow ? " aud-grow" : "") }, [el("span", { text: f.label }), input]));
  }
  const liveBox = el("input", { type: "checkbox" });
  liveBox.checked = true;
  liveBox.addEventListener("change", () => { st.live = liveBox.checked; paintStatus(); });
  const statusEl = el("span", { class: "muted small", role: "status" });
  bar.append(el("div", { class: "aud-live" }, [
    statusEl,
    el("label", { class: "check", title: "Reload every 10 seconds while this tab is visible" },
      [liveBox, el("span", { text: "auto-refresh" })]),
    el("button", { class: "btn btn-sm", type: "button", text: "Refresh", onclick: () => load() }),
  ]));
  const statsEl = el("div", { class: "aud-stats" });
  view.append(el("div", { class: "panel" }, [bar, statsEl]));

  /* --- table --- */
  const tbody = el("tbody");
  const table = el("table", { class: "tbl aud-table" }, [
    el("thead", {}, el("tr", {}, cfg.columns.map((c) =>
      el("th", { class: c.num ? "aud-num" : null, text: c.label })))),
    tbody,
  ]);
  const hostEl = el("div", {}, el("div", { class: "empty", text: "loading…" }));
  const countEl = el("span", { class: "muted small" });
  const moreBtn = el("button", { class: "btn btn-sm", type: "button", text: "Load more",
    onclick: () => { st.limit += PAGE; load(); } });
  view.append(el("div", { class: "panel" }, [hostEl, el("div", { class: "aud-foot" }, [countEl, moreBtn])]));

  /* --- drawer --- */
  let drawer = null;
  let opener = null;
  const closeDrawer = () => {
    if (!drawer) return;
    drawer.remove(); drawer = null; st.selected = null;
    tbody.querySelectorAll("tr.aud-sel").forEach((r) => r.classList.remove("aud-sel"));
    if (opener && opener.isConnected) opener.focus();
  };
  const openDrawer = (rec, row) => {
    if (drawer) drawer.remove();
    st.selected = rec.id;
    opener = row;
    tbody.querySelectorAll("tr").forEach((r) => r.classList.toggle("aud-sel", r === row));
    const closeBtn = el("button", { class: "btn btn-sm", type: "button", text: "Close", onclick: closeDrawer });
    drawer = el("aside", { class: "aud-drawer", role: "dialog", "aria-label": `${cfg.title} record ${rec.id}` }, [
      el("div", { class: "aud-drawer-head" }, [el("h2", { text: cfg.detailTitle(rec) }), closeBtn]),
      el("div", { class: "aud-drawer-body" }, cfg.detail(rec)),
    ]);
    view.append(drawer);
    closeBtn.focus();
  };
  const onKey = (e) => { if (e.key === "Escape") closeDrawer(); };
  document.addEventListener("keydown", onKey);

  /* --- data --- */
  const paintStatus = (msg) => {
    statusEl.textContent = msg || (st.live ? `updated ${new Date().toLocaleTimeString([], { hour12: false })}` : "paused");
  };

  function paintRows() {
    clear(tbody);
    for (const rec of st.records) {
      const row = el("tr", { tabindex: "0", class: rec.id === st.selected ? "aud-sel" : null },
        cfg.columns.map((c) => {
          const cell = c.cell(rec);
          return cell && cell.tagName === "TD" ? cell : el("td", { class: c.num ? "aud-num" : null }, cell);
        }));
      row.addEventListener("click", () => openDrawer(rec, row));
      row.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openDrawer(rec, row); }
      });
      tbody.append(row);
    }
    clear(hostEl);
    if (st.records.length) hostEl.append(el("div", { class: "aud-tablewrap" }, table));
    else hostEl.append(el("div", { class: "empty", text: cfg.empty || "no records match these filters" }));
    countEl.textContent = `showing ${st.records.length} · ${fmtNum(st.total)} in log`;
    moreBtn.style.display = st.records.length < st.limit ? "none" : "";
  }

  async function load() {
    const seq = ++st.seq;
    const p = new URLSearchParams({ limit: String(st.limit) });
    for (const [k, v] of Object.entries(filters)) if (v) p.set(k, v);
    const sp = new URLSearchParams();
    if (filters.since) sp.set("since", filters.since);
    try {
      const [list, stats] = await Promise.all([
        apiGet(`/api/audit/${cfg.stream}?${p}`),
        apiGet(`/api/audit/${cfg.stream}/stats?${sp}`).catch(() => null),
      ]);
      if (seq !== st.seq || !view.isConnected) return;   // stale response or tab left
      st.records = list.records || [];
      st.total = list.total ?? st.records.length;
      paintRows();
      clear(statsEl);
      if (stats) {
        for (const [label, value, kind] of cfg.stats(stats, st.records)) {
          statsEl.append(el("span", { class: "aud-stat" + (kind ? ` aud-${kind}` : "") },
            [el("span", { text: label }), el("b", { text: String(value) })]));
        }
        for (const f of cfg.filters) if (f.dynamic) setOptions(f, f.dynamic(stats));
      }
      paintStatus();
    } catch (e) {
      if (seq !== st.seq || !view.isConnected) return;
      clear(hostEl);
      const missing = isModuleMissing(e);
      const detail = e.body && e.body.detail ? String(e.body.detail) : e.message;
      hostEl.append(el("div", {
        class: "notice " + (missing ? "notice-warn" : "notice-err"),
        text: missing ? "audit module not loaded yet" : `failed to load ${cfg.title.toLowerCase()}: ${detail}`,
      }));
      countEl.textContent = "";
      moreBtn.style.display = "none";
      paintStatus("load failed");
    }
  }

  syncExport();
  load();
  st.timer = setInterval(() => {
    if (st.live && !document.hidden && view.isConnected) load();
  }, 10000);

  return () => {
    clearInterval(st.timer);
    clearTimeout(debounce);
    document.removeEventListener("keydown", onKey);
    st.seq++;                       // drop any in-flight response
  };
}

/* ------------------------------------------------------------- traffic tab */

const SOURCES = ["crawler", "sqli_scanner", "xss_scanner", "promptinject_scanner", "portscan", "fuzzer",
  "shodan_client", "cve_lookup", "versions", "owasp", "recon", "reports_push", "mcp_client", "llm", "chat", "other"];

function statusBadge(rec) {
  const c = rec.status_code;
  if (c == null) return badge("ERR", "bad");
  return badge(String(c), c < 300 ? "ok" : c < 400 ? "info" : c < 500 ? "warn" : "bad");
}

const VERDICT_KIND = { in_scope: "ok", out_of_scope: "bad", bypass_on: "warn", no_scope_check: "" };
const VERDICT_HELP = {
  in_scope: "Assumed in scope: the caller scope-checked the target (not re-verified by the hook unless tagged).",
  out_of_scope: "The caller tagged this request as out of scope.",
  bypass_on: "Scope enforcement was bypassed when this request was sent.",
  no_scope_check: "No scope check applies (third-party API or internal call).",
};

function verdictBadge(rec) {
  const v = rec.scope_verdict || "no_scope_check";
  const b = badge(v.replace(/_/g, " "), VERDICT_KIND[v] ?? "");
  b.title = VERDICT_HELP[v] || "";
  if (rec.scope_match === false && v === "in_scope") {
    return el("span", {}, [b, el("span", { class: "aud-mismatch",
      title: "Labelled in scope, but this URL did not match the scope loaded at request time", text: "!" })]);
  }
  return b;
}

function headerText(h) {
  return Object.entries(h || {}).map(([k, v]) => `${k}: ${v}`).join("\n");
}

export async function renderTraffic(view) {
  return createLogView(view, {
    stream: "traffic",
    title: "Traffic",
    sub: "every HTTP request sent by the suite's instrumented clients",
    empty: "no requests recorded for these filters",
    filters: [
      { key: "source", label: "source", type: "select",
        options: [["", "all sources"], ...SOURCES.map((s) => [s, s])],
        dynamic: (s) => Object.keys(s.by_source || {}) },
      { key: "status", label: "status", type: "select",
        options: [["", "any status"], ["2xx", "2xx"], ["3xx", "3xx"], ["4xx", "4xx"], ["5xx", "5xx"], ["error", "failed"]] },
      { key: "q", label: "URL contains", type: "text", grow: true, placeholder: "/login, host.example…" },
      TIME_FILTER,
    ],
    columns: [
      { label: "time", cell: (r) => el("span", { class: "aud-time", title: r.at, text: fmtClock(r.at) }) },
      { label: "source", cell: (r) => el("span", { class: "tag", text: r.source || "other" }) },
      { label: "method", cell: (r) => el("span", { class: "mono", text: r.method || "" }) },
      { label: "url", cell: (r) => el("td", { class: "aud-clip mono", title: r.url || "", text: r.url || "" }) },
      { label: "status", cell: (r) => statusBadge(r) },
      { label: "duration", num: true, cell: (r) => fmtDur(r.duration_ms) },
      { label: "size", num: true, cell: (r) => fmtBytes(r.resp_bytes) },
      { label: "scope", cell: (r) => verdictBadge(r) },
    ],
    stats: (s) => {
      const cls = s.by_status_class || {};
      return [
        ["requests", fmtNum(s.total)],
        ["last hour", `${fmtNum(s.last_hour?.requests ?? 0)} (${s.last_hour?.requests_per_min ?? 0}/min)`],
        ["2xx", fmtNum(cls["2xx"] || 0)],
        ["3xx", fmtNum(cls["3xx"] || 0)],
        ["4xx", fmtNum(cls["4xx"] || 0), cls["4xx"] ? "warn" : ""],
        ["5xx", fmtNum(cls["5xx"] || 0), cls["5xx"] ? "bad" : ""],
        ["failed", fmtNum(cls.error || 0), cls.error ? "bad" : ""],
        ...(s.by_scope_verdict?.bypass_on ? [["sent with bypass on", fmtNum(s.by_scope_verdict.bypass_on), "warn"]] : []),
      ];
    },
    detailTitle: (r) => `${r.method || "GET"} request`,
    detail: (r) => [
      block("URL", r.url, { note: "secrets in the query string are redacted" }),
      kv([
        ["id", r.id],
        ["time", new Date(r.at).toLocaleString() + ` (${r.at})`],
        ["source", r.source],
        ["status", statusBadge(r)],
        ["error", r.error],
        ["duration", fmtDur(r.duration_ms)],
        ["request body", fmtBytes(r.req_bytes)],
        ["response body", fmtBytes(r.resp_bytes)],
        ["content type", r.content_type],
        ["user agent", r.user_agent],
        ["scope verdict", verdictBadge(r)],
        ["matched scope", r.scope_match == null ? "no scope loaded" : r.scope_match ? "yes" : "no"],
      ]),
      r.req_headers ? block("Request headers", headerText(r.req_headers)) : null,
      r.req_body ? block("Request body", r.req_body) : null,
      r.resp_headers ? block("Response headers", headerText(r.resp_headers)) : null,
      el("div", { class: "aud-note",
        text: "Authorization, Cookie and Set-Cookie values are stored as <redacted:N bytes>; response bodies are not recorded." }),
    ],
  });
}
