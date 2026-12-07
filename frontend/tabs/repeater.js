/* ===========================================================================
   repeater.js, Burp-Repeater-style HTTP inspection / replay.

   Two panes: a request editor on the left, the full response on the right.
   Build a request by hand, send it (scope-enforced), inspect the response,
   save / replay / tweak / re-send, import & export curl, diff sends, and pull
   requests back out of the audit Traffic log.

   Backend: /api/repeater/*  (see README_repeater.md). Scope verdict strip uses
   POST /api/scope/check. All CSS is injected below under .rep-*.
   =========================================================================== */

import { apiGet, apiPost, apiPatch, api, el, clear, toast, esc, isModuleMissing, state } from "/app.js";

const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const BODY_MODES = ["raw", "form", "json", "none"];

/* ------------------------------------------------------------------ styles */

const REP_CSS = `
.rep-wrap { display:flex; flex-direction:column; height:calc(100vh - var(--topbar-h) - 24px); gap:10px; }
body.bypass-on .rep-wrap { height:calc(100vh - var(--topbar-h) - 68px); }
.rep-top { display:flex; flex-wrap:wrap; gap:10px; align-items:center; }
.rep-top .rep-grow { flex:1; min-width:180px; }
.rep-panes { display:flex; gap:10px; flex:1; min-height:0; }
.rep-pane { flex:1; min-width:0; display:flex; flex-direction:column; background:var(--panel);
  border:1px solid var(--border); border-radius:var(--radius); overflow:hidden; }
.rep-pane-head { display:flex; align-items:center; gap:8px; padding:8px 11px; border-bottom:1px solid var(--border);
  background:var(--panel-alt); flex-wrap:wrap; }
.rep-pane-head h2 { margin:0; font-size:12.5px; font-weight:600; }
.rep-pane-body { padding:11px; overflow:auto; display:flex; flex-direction:column; gap:10px; flex:1; min-height:0; }
.rep-name-in { flex:1; min-width:120px; }
.rep-badge { display:inline-block; font-family:var(--mono); font-size:10.5px; font-weight:600; padding:1px 7px;
  border-radius:4px; border:1px solid var(--border); background:var(--panel-alt); color:var(--fg-dim); }
.rep-badge.ok   { color:var(--green); background:var(--green-bg); border-color:rgba(63,185,80,.3); }
.rep-badge.info { color:var(--accent); background:var(--accent-dim); border-color:var(--accent); }
.rep-badge.warn { color:var(--amber); background:var(--amber-bg); border-color:rgba(210,153,34,.3); }
.rep-badge.bad  { color:var(--red); background:var(--red-bg); border-color:rgba(248,81,73,.35); }
.rep-badge.muted{ color:var(--fg-muted); }
.rep-urlrow { display:flex; gap:6px; align-items:stretch; }
.rep-urlrow select { flex:0 0 auto; }
.rep-urlrow input { flex:1; font-family:var(--mono); }
.rep-verdict { font-size:11.5px; display:flex; align-items:center; gap:7px; min-height:18px; }
.rep-dot { width:9px; height:9px; border-radius:50%; background:var(--fg-muted); flex:0 0 auto; }
.rep-dot.ok { background:var(--green); } .rep-dot.warn { background:var(--amber); } .rep-dot.bad { background:var(--red); }
.rep-section { border:1px solid var(--border-soft); border-radius:var(--radius-sm); }
.rep-sec-head { display:flex; align-items:center; justify-content:space-between; gap:8px; padding:6px 9px;
  border-bottom:1px solid var(--border-soft); background:var(--bg-alt); }
.rep-sec-head h3 { margin:0; font-size:10.5px; font-weight:600; text-transform:uppercase; letter-spacing:.4px; color:var(--fg-muted); }
.rep-kvtable { width:100%; border-collapse:collapse; font-size:12px; }
.rep-kvtable td { padding:3px 5px; border-bottom:1px solid var(--border-soft); vertical-align:middle; }
.rep-kvtable td:last-child { width:34px; text-align:center; }
.rep-kvtable input { width:100%; font-family:var(--mono); font-size:12px; }
.rep-kvtable .rep-k { width:36%; }
.rep-tabs { display:flex; gap:2px; flex-wrap:wrap; }
.rep-tab { font-size:11.5px; padding:3px 11px; border:1px solid var(--border); background:var(--panel-alt);
  color:var(--fg-dim); border-radius:var(--radius-sm); cursor:pointer; }
.rep-tab.active { background:var(--accent-dim); color:var(--fg); border-color:var(--accent); }
.rep-body-ta { width:100%; min-height:130px; font-family:var(--mono); font-size:12px; resize:vertical;
  white-space:pre; overflow:auto; }
.rep-btns { display:flex; gap:7px; flex-wrap:wrap; align-items:center; }
.rep-resp-status { display:flex; gap:12px; align-items:baseline; flex-wrap:wrap; }
.rep-resp-status .rep-code { font-family:var(--mono); font-size:20px; font-weight:700; }
.rep-resp-status .rep-meta { font-size:12px; color:var(--fg-dim); font-family:var(--mono); }
.rep-pre { margin:0; padding:9px 11px; background:var(--bg); border:1px solid var(--border-soft);
  border-radius:var(--radius-sm); font-family:var(--mono); font-size:12px; line-height:1.5;
  white-space:pre-wrap; overflow-wrap:anywhere; overflow:auto; flex:1; min-height:0; }
.rep-pre.nowrap { white-space:pre; }
.rep-empty { color:var(--fg-muted); font-size:12.5px; padding:20px; text-align:center; }
.rep-vars { display:flex; flex-wrap:wrap; gap:6px; padding:8px 9px; }
.rep-var { font-family:var(--mono); font-size:11.5px; cursor:pointer; }
.rep-modal-bg { position:fixed; inset:0; background:rgba(0,0,0,.5); z-index:60; display:flex;
  align-items:center; justify-content:center; }
.rep-modal { background:var(--panel); border:1px solid var(--border); border-radius:var(--radius);
  width:min(680px,92vw); max-height:86vh; display:flex; flex-direction:column; box-shadow:0 18px 50px rgba(0,0,0,.45); }
.rep-modal-head { display:flex; align-items:center; justify-content:space-between; padding:11px 14px;
  border-bottom:1px solid var(--border); } .rep-modal-head h2 { margin:0; font-size:13.5px; }
.rep-modal-body { padding:14px; overflow:auto; display:flex; flex-direction:column; gap:10px; }
.rep-modal-body textarea { width:100%; min-height:150px; font-family:var(--mono); font-size:12px; }
.rep-list { display:flex; flex-direction:column; gap:1px; }
.rep-list-item { display:flex; gap:9px; align-items:center; padding:6px 9px; border-radius:var(--radius-sm);
  cursor:pointer; font-size:12.5px; }
.rep-list-item:hover, .rep-list-item.active { background:var(--accent-dim); }
.rep-list-item .rep-li-url { flex:1; font-family:var(--mono); font-size:11.5px; color:var(--fg-dim);
  overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.rep-diff-cols { display:grid; grid-template-columns:1fr 1fr; gap:10px; }
.rep-diff-add { color:var(--green); } .rep-diff-del { color:var(--red); }
.rep-redacted { color:var(--amber); }
.rep-hl-key { color:var(--accent); } .rep-hl-str { color:var(--green); }
.rep-hl-num { color:var(--amber); } .rep-hl-tag { color:var(--violet); }
.rep-side { display:flex; flex-direction:column; gap:7px; }
.rep-chip { font-size:11px; color:var(--fg-muted); }
`;

function injectRepCss() {
  if (document.getElementById("rep-css")) return;
  document.head.append(el("style", { id: "rep-css", text: REP_CSS }));
}

/* ----------------------------------------------------------------- helpers */

function fmtBytes(n) {
  if (n == null) return "-";
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} kB`;
  return `${(n / 1048576).toFixed(1)} MB`;
}
function fmtDur(ms) { return ms == null ? "-" : ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(2)} s`; }
function codeKind(c) { return c == null ? "bad" : c < 300 ? "ok" : c < 400 ? "info" : c < 500 ? "warn" : "bad"; }

async function copyText(text, what = "Copied") {
  try { await navigator.clipboard.writeText(String(text ?? "")); toast(`${what} to clipboard`, "ok", 1500); }
  catch { toast("Clipboard unavailable, copy manually", "err"); }
}

/** tiny JSON/HTML highlighter → HTML string (escaped first). */
function highlight(text, kind) {
  const s = esc(text);
  if (kind === "json") {
    return s
      .replace(/(&quot;(?:\\.|[^&]|&(?!quot;))*?&quot;)(\s*:)/g, '<span class="rep-hl-key">$1</span>$2')
      .replace(/:(\s*)(&quot;(?:\\.|[^&]|&(?!quot;))*?&quot;)/g, ':$1<span class="rep-hl-str">$2</span>')
      .replace(/\b(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)\b/g, '<span class="rep-hl-num">$1</span>')
      .replace(/\b(true|false|null)\b/g, '<span class="rep-hl-tag">$1</span>');
  }
  if (kind === "html") {
    return s.replace(/(&lt;\/?[a-zA-Z][\w:-]*)/g, '<span class="rep-hl-tag">$1</span>');
  }
  return s;
}

/** Render a <pre> whose <redacted…>/<truncated…> markers are highlighted. */
function markerPre(text, extraClass = "") {
  const pre = el("pre", { class: "rep-pre " + extraClass });
  const s = String(text ?? "");
  let last = 0;
  for (const m of s.matchAll(/<redacted(?::\d+ bytes)?>|<truncated:[^>]*>/g)) {
    pre.append(s.slice(last, m.index), el("span", { class: "rep-redacted", text: m[0] }));
    last = m.index + m[0].length;
  }
  pre.append(s.slice(last));
  return pre;
}

/* ================================================================= main tab */

export async function renderRepeater(view) {
  injectRepCss();

  // ---- tab state --------------------------------------------------------
  const S = {
    collections: [],
    requests: [],
    collectionId: "",     // active collection filter ("" = all)
    search: "",
    ed: blankEditor(),    // current editor model
    lastResult: null,     // last send_result
    scopeVars: { host: "", base: "" },
    respTab: "pretty",
  };

  function blankEditor() {
    return {
      id: null, collection_id: null, name: "", method: "GET", url: "",
      headers: [["", ""]], body: "", bodyMode: "none", tags: [], notes: "",
      last_send_id: null, saved: false,
    };
  }

  // ---- layout -----------------------------------------------------------
  view.append(el("div", { class: "page-head" }, [
    el("div", {}, [
      el("h1", { text: "Repeater" }),
      el("span", { class: "sub", text: "build, send and replay HTTP requests by hand, scope-enforced" }),
    ]),
  ]));

  const wrap = el("div", { class: "rep-wrap" });
  view.append(wrap);

  // top bar: collection switch / new, search, history
  const collSel = el("select", { onchange: () => { S.collectionId = collSel.value; loadRequests(); } });
  const searchIn = el("input", { type: "search", class: "mono rep-grow", placeholder: "search saved requests…",
    oninput: () => { S.search = searchIn.value.trim(); debouncedList(); } });
  const top = el("div", { class: "rep-top" }, [
    el("label", { class: "fld" }, [el("span", { text: "collection" }), collSel]),
    el("button", { class: "btn btn-sm", type: "button", text: "+ collection", onclick: newCollection }),
    searchIn,
    el("button", { class: "btn btn-sm", type: "button", text: "History", onclick: () => openHistory() }),
  ]);
  wrap.append(top);

  const panes = el("div", { class: "rep-panes" });
  const leftBody = el("div", { class: "rep-pane-body" });
  const rightBody = el("div", { class: "rep-pane-body" });
  const leftHeadName = el("input", { class: "rep-name-in", placeholder: "request name (optional)",
    oninput: () => { S.ed.name = leftHeadName.value; } });
  const savedBadge = el("span", { class: "rep-badge muted", text: "unsaved" });
  const leftPane = el("div", { class: "rep-pane" }, [
    el("div", { class: "rep-pane-head" }, [el("h2", { text: "Request" }), leftHeadName, savedBadge]),
    leftBody,
  ]);
  const rightPane = el("div", { class: "rep-pane" }, [
    el("div", { class: "rep-pane-head" }, [el("h2", { text: "Response" })]),
    rightBody,
  ]);
  panes.append(leftPane, rightPane);
  wrap.append(panes);

  // ---- data loads -------------------------------------------------------
  async function loadCollections() {
    try {
      const r = await apiGet("/api/repeater/collections");
      S.collections = r.collections || [];
    } catch (e) { S.collections = []; }
    clear(collSel);
    collSel.append(el("option", { value: "", text: "all requests" }));
    for (const c of S.collections) collSel.append(el("option", { value: c.id, text: c.name }));
    collSel.value = S.collectionId;
  }

  let _listTimer = null;
  function debouncedList() { clearTimeout(_listTimer); _listTimer = setTimeout(loadRequests, 250); }

  async function loadRequests() {
    const p = new URLSearchParams();
    if (S.collectionId) p.set("collection_id", S.collectionId);
    if (S.search) p.set("q", S.search);
    try {
      const r = await apiGet(`/api/repeater/requests?${p}`);
      S.requests = r.requests || [];
    } catch (e) { S.requests = []; }
    // nothing visual here beyond the quick-switcher list; left editor is primary
  }

  async function loadScopeVars() {
    try {
      const r = await apiGet("/api/scope");
      const sc = r.scope || {};
      S.scopeVars.host = (sc.hosts || [])[0] || "";
      S.scopeVars.base = (sc.url_prefixes || [])[0] || "";
    } catch (e) { /* ignore */ }
  }

  // ---- editor rendering -------------------------------------------------
  function renderEditor() {
    clear(leftBody);
    leftHeadName.value = S.ed.name || "";
    savedBadge.className = "rep-badge " + (S.ed.saved ? "ok" : "muted");
    savedBadge.textContent = S.ed.saved ? "saved" : "unsaved";

    // URL row (method + url)
    const methodSel = el("select", {}, METHODS.map((m) => el("option", { value: m, text: m })));
    methodSel.value = S.ed.method;
    methodSel.addEventListener("change", () => { S.ed.method = methodSel.value; });
    const urlIn = el("input", { type: "text", placeholder: "https://host/path?query", value: S.ed.url });
    urlIn.addEventListener("input", () => { S.ed.url = urlIn.value; syncParamsFromUrl(); updateVerdict(); });
    leftBody.append(el("div", { class: "rep-urlrow" }, [methodSel, urlIn]));

    // scope verdict strip
    const verdict = el("div", { class: "rep-verdict" }, [el("span", { class: "rep-dot" }), el("span", { text: "checking scope…" })]);
    leftBody.append(verdict);
    S._verdict = verdict;

    // query-params table (synced with URL)
    const paramsTbody = el("tbody");
    S._paramsTbody = paramsTbody;
    leftBody.append(section("Query params", el("table", { class: "rep-kvtable" }, [paramsTbody]),
      el("button", { class: "btn btn-sm", type: "button", text: "+ param",
        onclick: () => { addParamRow("", ""); rebuildUrlFromParams(); } })));
    syncParamsFromUrl();

    // headers table
    const hdrTbody = el("tbody");
    S._hdrTbody = hdrTbody;
    leftBody.append(section("Headers", el("table", { class: "rep-kvtable" }, [hdrTbody]),
      el("button", { class: "btn btn-sm", type: "button", text: "+ header",
        onclick: () => { S.ed.headers.push(["", ""]); renderHeaderRows(); } })));
    renderHeaderRows();

    // body with content-type tabs
    const bodyTa = el("textarea", { class: "rep-body-ta mono", placeholder: "request body" });
    bodyTa.value = S.ed.body || "";
    bodyTa.addEventListener("input", () => { S.ed.body = bodyTa.value; });
    S._bodyTa = bodyTa;
    const modeTabs = el("div", { class: "rep-tabs" }, BODY_MODES.map((m) =>
      el("span", {
        class: "rep-tab" + (S.ed.bodyMode === m ? " active" : ""), text: m, "data-mode": m,
        onclick: () => { S.ed.bodyMode = m; renderBodyTabs(); },
      })));
    S._modeTabs = modeTabs;
    const bodySec = section("Body", bodyTa);
    bodySec.querySelector(".rep-sec-head").append(modeTabs);
    leftBody.append(bodySec);
    renderBodyTabs();

    // action buttons
    leftBody.append(el("div", { class: "rep-btns" }, [
      el("button", { class: "btn btn-primary btn-sm", type: "button", text: "Send ▸", onclick: doSend }),
      el("button", { class: "btn btn-sm", type: "button", text: "Save", onclick: doSave }),
      el("button", { class: "btn btn-sm", type: "button", text: "Import curl", onclick: openImportCurl }),
      el("button", { class: "btn btn-sm", type: "button", text: "Copy as curl", onclick: copyCurl }),
      el("button", { class: "btn btn-sm", type: "button", text: "Variables", onclick: toggleVars }),
      el("button", { class: "btn btn-sm", type: "button", text: "New", onclick: () => { S.ed = blankEditor(); renderEditor(); } }),
      S.ed.id ? el("button", { class: "btn btn-sm", type: "button", text: "Delete", onclick: doDelete }) : null,
    ]));
    const varsBox = el("div", { class: "rep-section", style: "display:none" });
    S._varsBox = varsBox;
    leftBody.append(varsBox);
    renderVars();

    updateVerdict();
  }

  function section(title, content, headExtra) {
    const head = el("div", { class: "rep-sec-head" }, [el("h3", { text: title })]);
    if (headExtra) head.append(headExtra);
    return el("div", { class: "rep-section" }, [head, el("div", { style: "padding:7px 9px" }, content)]);
  }

  function renderHeaderRows() {
    clear(S._hdrTbody);
    S.ed.headers.forEach((h, idx) => {
      const k = el("input", { class: "rep-k", placeholder: "Header", value: h[0] });
      const v = el("input", { placeholder: "value", value: h[1] });
      k.addEventListener("input", () => { S.ed.headers[idx][0] = k.value; });
      v.addEventListener("input", () => { S.ed.headers[idx][1] = v.value; });
      const del = el("button", { class: "btn btn-sm", type: "button", text: "×",
        onclick: () => { S.ed.headers.splice(idx, 1); if (!S.ed.headers.length) S.ed.headers.push(["", ""]); renderHeaderRows(); } });
      S._hdrTbody.append(el("tr", {}, [el("td", { class: "rep-k" }, k), el("td", {}, v), el("td", {}, del)]));
    });
  }

  // params <-> url
  function addParamRow(key, val) {
    const k = el("input", { class: "rep-k", placeholder: "param", value: key });
    const v = el("input", { placeholder: "value", value: val });
    k.addEventListener("input", rebuildUrlFromParams);
    v.addEventListener("input", rebuildUrlFromParams);
    const del = el("button", { class: "btn btn-sm", type: "button", text: "×",
      onclick: (e) => { e.target.closest("tr").remove(); rebuildUrlFromParams(); } });
    S._paramsTbody.append(el("tr", {}, [el("td", { class: "rep-k" }, k), el("td", {}, v), el("td", {}, del)]));
  }
  let _syncingUrl = false;
  function syncParamsFromUrl() {
    if (_syncingUrl) return;
    clear(S._paramsTbody);
    let qs = "";
    const qi = (S.ed.url || "").indexOf("?");
    if (qi >= 0) qs = S.ed.url.slice(qi + 1);
    const usp = new URLSearchParams(qs);
    let any = false;
    for (const [k, v] of usp.entries()) { addParamRow(k, v); any = true; }
    if (!any) addParamRow("", "");
  }
  function rebuildUrlFromParams() {
    const rows = [...S._paramsTbody.querySelectorAll("tr")];
    const usp = new URLSearchParams();
    for (const r of rows) {
      const ins = r.querySelectorAll("input");
      const k = ins[0].value.trim();
      if (k) usp.set(k, ins[1].value);
    }
    const base = (S.ed.url || "").split("?")[0];
    const qs = usp.toString();
    S.ed.url = qs ? `${base}?${decodeURIComponent(qs)}` : base;
    _syncingUrl = true;
    const urlIn = leftBody.querySelector(".rep-urlrow input");
    if (urlIn) urlIn.value = S.ed.url;
    _syncingUrl = false;
    updateVerdict();
  }

  function renderBodyTabs() {
    [...S._modeTabs.children].forEach((t) => t.classList.toggle("active", t.dataset.mode === S.ed.bodyMode));
    const none = S.ed.bodyMode === "none";
    S._bodyTa.disabled = none;
    S._bodyTa.placeholder = none ? "(no body for this request)" : "request body";
  }

  function renderVars() {
    clear(S._varsBox);
    S._varsBox.append(el("div", { class: "rep-sec-head" }, [el("h3", { text: "Scope variables" })]));
    const tokens = [
      ["{{host}}", S.scopeVars.host || "(no scope host)"],
      ["{{base}}", S.scopeVars.base || "(no scope base)"],
    ];
    S._varsBox.append(el("div", { class: "rep-vars" },
      tokens.map(([tok, val]) => el("span", { class: "rep-badge info rep-var", title: `insert ${tok} → ${val}`,
        text: `${tok} = ${val}`, onclick: () => insertToken(tok) }))));
    S._varsBox.append(el("div", { class: "rep-chip", style: "padding:0 9px 8px",
      text: "Tokens are substituted (simple string replace) in URL, header values and body on send." }));
  }
  function toggleVars() { S._varsBox.style.display = S._varsBox.style.display === "none" ? "block" : "none"; }
  function insertToken(tok) {
    const urlIn = leftBody.querySelector(".rep-urlrow input");
    S.ed.url = (S.ed.url || "") + tok;
    if (urlIn) urlIn.value = S.ed.url;
    toast(`inserted ${tok} into URL`, "ok", 1400);
    updateVerdict();
  }

  // ---- model <-> wire ---------------------------------------------------
  function substituteVars(s) {
    return String(s ?? "")
      .replaceAll("{{host}}", S.scopeVars.host || "")
      .replaceAll("{{base}}", S.scopeVars.base || "");
  }
  function contentTypeForMode() {
    if (S.ed.bodyMode === "json") return "application/json";
    if (S.ed.bodyMode === "form") return "application/x-www-form-urlencoded";
    return null; // raw uses explicit headers; none has no body
  }
  function editorToRequest({ substitute = true } = {}) {
    const sub = substitute ? substituteVars : ((x) => x);
    const headers = S.ed.headers.filter((h) => h[0].trim()).map((h) => [h[0], sub(h[1])]);
    return {
      id: S.ed.id || undefined,
      collection_id: S.ed.collection_id || S.collectionId || null,
      name: S.ed.name || "",
      method: S.ed.method,
      url: sub(S.ed.url),
      headers,
      body: S.ed.bodyMode === "none" ? null : sub(S.ed.body),
      content_type: contentTypeForMode(),
      tags: S.ed.tags || [],
      notes: S.ed.notes || "",
    };
  }
  function loadIntoEditor(req, { saved = true } = {}) {
    const ct = (req.content_type || "").toLowerCase();
    let mode = "raw";
    if (req.body == null || req.body === "") mode = "none";
    else if (ct.includes("json")) mode = "json";
    else if (ct.includes("urlencoded") || ct.includes("form")) mode = "form";
    S.ed = {
      id: req.id || null,
      collection_id: req.collection_id || null,
      name: req.name || "",
      method: (req.method || "GET").toUpperCase(),
      url: req.url || "",
      headers: (req.headers && req.headers.length ? req.headers.map((h) => [h[0], h[1]]) : [["", ""]]),
      body: req.body || "",
      bodyMode: mode,
      tags: req.tags || [],
      notes: req.notes || "",
      last_send_id: req.last_send_id || null,
      saved,
    };
    renderEditor();
  }

  // ---- scope verdict ----------------------------------------------------
  let _verdictTimer = null;
  function updateVerdict() {
    clearTimeout(_verdictTimer);
    _verdictTimer = setTimeout(doVerdict, 350);
  }
  async function doVerdict() {
    const v = S._verdict;
    if (!v) return;
    const dot = v.querySelector(".rep-dot");
    const label = v.querySelector("span:last-child");
    const raw = substituteVars(S.ed.url);
    let host = "", port = null;
    try { const u = new URL(raw); host = u.hostname; port = u.port ? Number(u.port) : (u.protocol === "https:" ? 443 : 80); }
    catch { dot.className = "rep-dot"; label.textContent = "enter a full URL"; return; }
    const bypass = state.health?.bypass?.enabled;
    try {
      const r = await apiPost("/api/scope/check", { host, port, url: raw });
      if (bypass) { dot.className = "rep-dot warn"; label.textContent = "scope bypass ON, will send"; return; }
      if (r.ok) { dot.className = "rep-dot ok"; label.textContent = "in scope"; }
      else {
        dot.className = "rep-dot bad";
        const why = [["host", r.host], ["port", r.port], ["url", r.url]]
          .filter(([, o]) => o && !o.ok).map(([n]) => n).join(", ");
        label.textContent = `out of scope${why ? " (" + why + ")" : ""}, send will be refused`;
      }
    } catch (e) { dot.className = "rep-dot"; label.textContent = "scope check unavailable"; }
  }

  // ---- actions ----------------------------------------------------------
  async function doSend() {
    const body = editorToRequest();
    body.save = false;
    renderResponse({ loading: true });
    try {
      const result = await apiPost("/api/repeater/send", body);
      S.lastResult = result;
      if (result.request_id) { S.ed.id = result.request_id; S.ed.saved = true; }
      renderResponse({ result });
      if (result.error) toast(result.error, result.scope_verdict === "out_of_scope" ? "err" : "err");
      else toast(`${result.response.status_code} · ${fmtDur(result.response.elapsed_ms)}`, "ok", 1800);
    } catch (e) {
      renderResponse({ error: e.body?.detail || e.message });
    }
  }
  async function doSave() {
    const body = editorToRequest();
    try {
      const r = await apiPost("/api/repeater/requests", body);
      S.ed.id = r.id; S.ed.saved = true;
      savedBadge.className = "rep-badge ok"; savedBadge.textContent = "saved";
      toast("Request saved", "ok", 1500);
      await loadRequests();
    } catch (e) { toast("Save failed: " + (e.body?.detail || e.message), "err"); }
  }
  async function doDelete() {
    if (!S.ed.id) return;
    try {
      await api(`/api/repeater/requests/${encodeURIComponent(S.ed.id)}`, { method: "DELETE" });
      toast("Deleted", "ok", 1400);
      S.ed = blankEditor(); renderEditor(); await loadRequests();
    } catch (e) { toast("Delete failed: " + (e.body?.detail || e.message), "err"); }
  }
  async function copyCurl() {
    try {
      const r = await apiPost("/api/repeater/export_curl", editorToRequest({ substitute: false }));
      await copyText(r.curl, "curl command");
    } catch (e) { toast("Export failed: " + (e.body?.detail || e.message), "err"); }
  }

  // ---- response rendering ----------------------------------------------
  function renderResponse({ loading, result, error } = {}) {
    clear(rightBody);
    if (loading) { rightBody.append(el("div", { class: "rep-empty", text: "sending…" })); return; }
    if (error) { rightBody.append(el("div", { class: "notice notice-err", text: String(error) })); return; }
    if (!result) { rightBody.append(el("div", { class: "rep-empty", text: "send a request to see the response here" })); return; }

    const verdictBadge = el("span", { class: "rep-badge " + (
      result.scope_verdict === "in_scope" ? "ok" : result.scope_verdict === "bypass_on" ? "warn" : "bad"),
      text: result.scope_verdict.replace(/_/g, " ") });

    if (result.error) {
      rightBody.append(
        el("div", { class: "rep-resp-status" }, [verdictBadge]),
        el("div", { class: "notice notice-err", text: result.error }),
      );
      return;
    }

    const resp = result.response;
    rightBody.append(el("div", { class: "rep-resp-status" }, [
      el("span", { class: "rep-code", style: `color:var(--${codeKind(resp.status_code) === "ok" ? "green" : codeKind(resp.status_code) === "info" ? "accent" : codeKind(resp.status_code) === "warn" ? "amber" : "red"})`,
        text: String(resp.status_code) }),
      el("span", { class: "rep-meta", text: fmtDur(resp.elapsed_ms) }),
      el("span", { class: "rep-meta", text: fmtBytes(resp.body_size) }),
      el("span", { class: "rep-meta", text: resp.content_type || "" }),
      verdictBadge,
    ]));

    // diff with previous (same request)
    const btnRow = el("div", { class: "rep-btns" }, [
      el("button", { class: "btn btn-sm", type: "button", text: "Copy body", onclick: () => copyText(resp.body_text, "Body") }),
    ]);
    if (result.request_id) {
      btnRow.append(el("button", { class: "btn btn-sm", type: "button", text: "Diff with previous",
        onclick: () => diffWithPrevious(result) }));
    }
    rightBody.append(btnRow);

    // tabs
    const tabNames = [["pretty", "Pretty"], ["raw", "Raw"], ["headers", "Headers"], ["redirects", "Redirect chain"]];
    const tabs = el("div", { class: "rep-tabs" }, tabNames.map(([k, lbl]) =>
      el("span", { class: "rep-tab" + (S.respTab === k ? " active" : ""), "data-k": k, text: lbl,
        onclick: () => { S.respTab = k; paintRespBody(); } })));
    rightBody.append(tabs);
    const bodyHost = el("div", { style: "flex:1; min-height:0; display:flex; flex-direction:column" });
    rightBody.append(bodyHost);

    function paintRespBody() {
      [...tabs.children].forEach((t) => t.classList.toggle("active", t.dataset.k === S.respTab));
      clear(bodyHost);
      const ct = (resp.content_type || "").toLowerCase();
      if (S.respTab === "pretty") {
        let text = resp.body_text, kind = "";
        if (ct.includes("json")) { try { text = JSON.stringify(JSON.parse(resp.body_text), null, 2); kind = "json"; } catch {} }
        else if (ct.includes("html") || ct.includes("xml")) kind = "html";
        if (kind) bodyHost.append(el("pre", { class: "rep-pre", html: highlight(text, kind) }));
        else bodyHost.append(markerPre(text));
      } else if (S.respTab === "raw") {
        bodyHost.append(markerPre(resp.body_text, "nowrap"));
      } else if (S.respTab === "headers") {
        bodyHost.append(markerPre((resp.headers || []).map(([k, v]) => `${k}: ${v}`).join("\n")));
      } else {
        const chain = resp.redirected_from || [];
        bodyHost.append(chain.length
          ? markerPre(chain.concat([result.request_snapshot.url]).join("\n  → "))
          : el("div", { class: "rep-empty", text: "no redirects followed" }));
      }
    }
    paintRespBody();
  }

  async function diffWithPrevious(result) {
    try {
      const hist = await apiGet(`/api/repeater/sends?request_id=${encodeURIComponent(result.request_id)}&limit=5`);
      const sends = (hist.sends || []).filter((s) => s.response && s.id !== result.id);
      if (!sends.length) { toast("no previous send to diff against", "warn"); return; }
      const d = await apiPost("/api/repeater/diff", { a: sends[0].id, b: result.id });
      openDiffModal(d, `previous (${sends[0].id}) ↔ current`);
    } catch (e) { toast("Diff failed: " + (e.body?.detail || e.message), "err"); }
  }

  // ---- modals -----------------------------------------------------------
  function modal(title, bodyNodes) {
    const bg = el("div", { class: "rep-modal-bg", onclick: (e) => { if (e.target === bg) bg.remove(); } });
    const box = el("div", { class: "rep-modal" }, [
      el("div", { class: "rep-modal-head" }, [el("h2", { text: title }),
        el("button", { class: "btn btn-sm", type: "button", text: "Close", onclick: () => bg.remove() })]),
      el("div", { class: "rep-modal-body" }, bodyNodes),
    ]);
    bg.append(box);
    document.body.append(bg);
    return bg;
  }

  function openImportCurl() {
    const ta = el("textarea", { placeholder: "curl 'https://host/path' -H 'Accept: */*' --data '{}'" });
    const warnHost = el("div", {});
    const bg = modal("Import curl", [
      ta, warnHost,
      el("div", { class: "rep-btns" }, [
        el("button", { class: "btn btn-primary btn-sm", type: "button", text: "Parse → editor", onclick: async () => {
          try {
            const req = await apiPost("/api/repeater/import_curl", { curl: ta.value });
            loadIntoEditor(req, { saved: false });
            if (req.warnings && req.warnings.length) toast(`imported with ${req.warnings.length} warning(s)`, "warn");
            else toast("curl imported", "ok", 1400);
            bg.remove();
          } catch (e) { clear(warnHost); warnHost.append(el("div", { class: "notice notice-err", text: e.body?.detail || e.message })); }
        } }),
      ]),
    ]);
    ta.focus();
  }

  async function openHistory() {
    let sends = [];
    try { const r = await apiGet("/api/repeater/sends?limit=50"); sends = r.sends || []; }
    catch (e) { toast("history unavailable", "err"); return; }
    const list = el("div", { class: "rep-list" }, sends.length ? sends.map((s) => {
      const code = s.response ? s.response.status_code : "ERR";
      const kind = s.response ? codeKind(s.response.status_code) : "bad";
      const snap = s.request_snapshot || {};
      const item = el("div", { class: "rep-list-item" }, [
        el("span", { class: "rep-badge " + kind, text: String(code) }),
        el("span", { class: "mono", style: "flex:0 0 52px", text: snap.method || "" }),
        el("span", { class: "rep-li-url", text: snap.url || "" }),
        el("span", { class: "rep-chip", text: new Date(s.sent_at).toLocaleTimeString([], { hour12: false }) }),
      ]);
      item.addEventListener("click", () => { loadIntoEditor(snap, { saved: !!s.request_id }); S.lastResult = s; renderResponse({ result: s }); bg.remove(); });
      return item;
    }) : [el("div", { class: "rep-empty", text: "no sends yet" })]);
    const bg = modal("Send history (last 50)", [list]);
  }

  function openDiffModal(d, title) {
    const nodes = [];
    nodes.push(el("div", { class: "rep-sec-head" }, [el("h3", { text: `${d.kind} diff` })]));
    const h = d.headers;
    const hp = [];
    for (const [k, v] of h.added) hp.push(el("div", { class: "rep-diff-add mono", text: `+ ${k}: ${v}` }));
    for (const [k, v] of h.removed) hp.push(el("div", { class: "rep-diff-del mono", text: `- ${k}: ${v}` }));
    for (const [k, av, bv] of h.changed) hp.push(el("div", { class: "mono" }, [
      el("span", { class: "rep-diff-del", text: `~ ${k}: ${av}` }), el("span", { text: " → " }), el("span", { class: "rep-diff-add", text: bv })]));
    nodes.push(section("Headers", hp.length ? el("div", {}, hp) : el("div", { class: "rep-chip", text: "no header changes" })));
    const b = d.body;
    const bp = [];
    if (b.identical) bp.push(el("div", { class: "rep-chip", text: "bodies identical" }));
    else {
      for (const line of b.removed.slice(0, 200)) bp.push(el("div", { class: "rep-diff-del mono", text: `- ${line}` }));
      for (const line of b.added.slice(0, 200)) bp.push(el("div", { class: "rep-diff-add mono", text: `+ ${line}` }));
    }
    nodes.push(section("Body", el("div", { style: "max-height:300px; overflow:auto" }, bp)));
    modal(title || "Diff", nodes);
  }

  async function newCollection() {
    const nameIn = el("input", { type: "text", placeholder: "collection name" });
    const descIn = el("input", { type: "text", placeholder: "description (optional)" });
    const bg = modal("New collection", [
      el("label", { class: "fld" }, [el("span", { text: "name" }), nameIn]),
      el("label", { class: "fld" }, [el("span", { text: "description" }), descIn]),
      el("div", { class: "rep-btns" }, [
        el("button", { class: "btn btn-primary btn-sm", type: "button", text: "Create", onclick: async () => {
          if (!nameIn.value.trim()) { toast("name required", "warn"); return; }
          try {
            const r = await apiPost("/api/repeater/collections", { name: nameIn.value, description: descIn.value });
            S.collectionId = r.id || S.collectionId;
            await loadCollections(); collSel.value = S.collectionId; await loadRequests();
            toast("collection created", "ok", 1400); bg.remove();
          } catch (e) { toast("create failed: " + (e.body?.detail || e.message), "err"); }
        } }),
      ]),
    ]);
    nameIn.focus();
  }

  // quick-switcher (Ctrl+K)
  async function openQuickSwitcher() {
    await loadRequests();
    const searchBox = el("input", { type: "search", placeholder: "jump to a saved request…" });
    const listHost = el("div", { class: "rep-list" });
    function paint(items) {
      clear(listHost);
      if (!items.length) { listHost.append(el("div", { class: "rep-empty", text: "no matches" })); return; }
      for (const r of items.slice(0, 40)) {
        const item = el("div", { class: "rep-list-item" }, [
          el("span", { class: "mono", style: "flex:0 0 52px", text: r.method }),
          el("span", { class: "rep-li-url", text: r.name ? `${r.name}, ${r.url}` : r.url }),
        ]);
        item.addEventListener("click", async () => {
          try { const d = await apiGet(`/api/repeater/requests/${encodeURIComponent(r.id)}`); loadIntoEditor(d.request, { saved: true }); }
          catch { loadIntoEditor(r, { saved: true }); }
          bg.remove();
        });
        listHost.append(item);
      }
    }
    searchBox.addEventListener("input", () => {
      const q = searchBox.value.trim().toLowerCase();
      paint(S.requests.filter((r) => !q || `${r.name} ${r.url} ${r.method}`.toLowerCase().includes(q)));
    });
    const bg = modal("Quick switch (saved requests)", [searchBox, listHost]);
    paint(S.requests);
    searchBox.focus();
  }

  // ---- keyboard ---------------------------------------------------------
  function onKey(e) {
    if (!view.isConnected) return;
    const mod = e.ctrlKey || e.metaKey;
    if (mod && e.key === "Enter") { e.preventDefault(); doSend(); }
    else if (mod && (e.key === "s" || e.key === "S")) { e.preventDefault(); doSave(); }
    else if (mod && (e.key === "k" || e.key === "K")) { e.preventDefault(); openQuickSwitcher(); }
  }
  document.addEventListener("keydown", onKey);

  // ---- boot -------------------------------------------------------------
  await Promise.all([loadCollections(), loadRequests(), loadScopeVars()]);
  renderEditor();
  renderResponse({});

  return () => {
    document.removeEventListener("keydown", onKey);
    clearTimeout(_verdictTimer);
    clearTimeout(_listTimer);
    document.querySelectorAll(".rep-modal-bg").forEach((m) => m.remove());
  };
}
