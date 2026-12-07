/* Search tab, query the crawled index (/api/search/*).
   Top bar (query, host, category), collapsible crawl panel, result list, and a
   detail drawer (record, metadata, links, snapshots + compare, observations).
   Every endpoint degrades to a "Search module not loaded yet" notice on 404. */

import { apiGet, apiPost, el, clear, toast, isModuleMissing, fmtTime, sevClass, SEVERITIES } from "/app.js";

const STYLE_ID = "search-tab-style";
const NOT_LOADED = "Search module not loaded yet";
const EMPTY_INDEX = "The index is empty. Start a crawl from the panel above.";
const CATEGORIES = ["api", "documentation", "login", "form", "static", "media", "other"];
const OBS_CATEGORIES = [
  ["api_docs", "API documentation"],
  ["technical_docs", "Technical documents"],
  ["application_overview", "Application overview"],
  ["changed_content", "Changed content"],
  ["other_observations", "Other observation"],
];
const RESULT_LIMIT = 50;
const LIST_CAP = 200;

const CSS = `
.sr-bar { display:flex; gap:8px; align-items:stretch; flex-wrap:wrap; }
.sr-bar input[type=search] { flex:1 1 320px; font-size:16px; padding:11px 14px; border-radius:22px; }
.sr-bar select { flex:0 1 220px; width:auto; }
.sr-bar .btn { padding:0 20px; border-radius:22px; }
.sr-cats { margin-top:10px; align-items:center; }
.sr-crawl > summary { cursor:pointer; font-weight:600; font-size:13.5px; }
.sr-crawl[open] > summary { margin-bottom:12px; }
.sr-meta-line { color:var(--fg-muted); font-size:12px; margin:14px 2px 6px; min-height:17px; }
.sr-result { padding:11px 10px; border-radius:var(--radius-sm); cursor:pointer; border:1px solid transparent; }
.sr-result:hover { background:var(--panel); }
.sr-result.sel { background:var(--panel); border-color:var(--accent); }
.sr-result .t { font-size:16px; font-weight:500; overflow-wrap:anywhere; }
.sr-result .u { color:var(--fg-muted); font-size:11.5px; font-family:var(--mono); overflow-wrap:anywhere; margin:1px 0 3px; }
.sr-result .s { color:var(--fg-dim); font-size:13px; display:-webkit-box; -webkit-line-clamp:3; -webkit-box-orient:vertical; overflow:hidden; overflow-wrap:anywhere; }
.sr-result mark, .sr-drawer mark { background:var(--amber-bg); color:var(--fg); border-radius:2px; padding:0 1px; }
.sr-chips { display:flex; flex-wrap:wrap; gap:6px; margin-top:6px; align-items:center; }
.sr-cat { text-transform:uppercase; letter-spacing:.4px; font-weight:600; font-size:10.5px; }
.sr-cat-api { color:var(--violet); border-color:rgba(163,113,247,.4); background:var(--violet-bg); }
.sr-cat-login, .sr-cat-form { color:var(--amber); border-color:rgba(210,153,34,.35); background:var(--amber-bg); }
.sr-cat-documentation { color:var(--accent); border-color:var(--accent-dim); }
.sr-st-2 { color:var(--green); } .sr-st-3 { color:var(--accent); } .sr-st-4 { color:var(--amber); } .sr-st-5 { color:var(--red); }
.sr-auth { color:var(--amber); border-color:rgba(210,153,34,.35); }
.sr-drawer { position:fixed; top:var(--topbar-h); right:0; bottom:0; width:min(540px, 100vw); z-index:40;
  background:var(--bg-alt); border-left:1px solid var(--border); box-shadow:-10px 0 28px rgba(0,0,0,.35);
  display:flex; flex-direction:column; }
.sr-drawer-head { display:flex; gap:10px; align-items:flex-start; justify-content:space-between; padding:14px 16px; border-bottom:1px solid var(--border); }
.sr-drawer-head h2 { margin:0; font-size:15px; font-weight:600; overflow-wrap:anywhere; }
.sr-drawer-body { overflow:auto; padding:14px 16px 28px; display:flex; flex-direction:column; gap:16px; }
.sr-sec h3 { margin:0 0 8px; font-size:11px; font-weight:600; text-transform:uppercase; letter-spacing:.5px; color:var(--fg-muted); }
.sr-links { margin:8px 0 0; padding:0; list-style:none; max-height:220px; overflow:auto; border:1px solid var(--border-soft); border-radius:var(--radius-sm); }
.sr-links li { padding:5px 9px; font-family:var(--mono); font-size:11.5px; overflow-wrap:anywhere; border-bottom:1px solid var(--border-soft); }
.sr-links li:last-child { border-bottom:0; }
.sr-snap { display:flex; align-items:center; gap:8px; padding:5px 0; font-size:12px; border-bottom:1px solid var(--border-soft); }
.sr-snap input { width:auto; }
.sr-kv td:first-child { color:var(--fg-muted); white-space:nowrap; width:1%; vertical-align:top; }
.sr-kv td { overflow-wrap:anywhere; }
.sr-obs { border-left:3px solid var(--border); padding:4px 0 4px 10px; font-size:12.5px; }
@media (max-width: 800px) { .sr-drawer { top:0; } }
`;

/* ----------------------------------------------------------- pure helpers */

/** Only http(s) URLs may become hrefs, crawled content is untrusted. */
export function safeHref(url) {
  try {
    const u = new URL(String(url));
    return u.protocol === "http:" || u.protocol === "https:" ? u.href : null;
  } catch { return null; }
}

export function fmtBytes(n) {
  const v = Number(n);
  if (n == null || !Number.isFinite(v)) return "-";
  if (v < 1024) return `${v} B`;
  if (v < 1048576) return `${(v / 1024).toFixed(1)} kB`;
  return `${(v / 1048576).toFixed(1)} MB`;
}

/** Split text into [{text, hit}] segments around query terms (for <mark>). */
export function highlightParts(text, query) {
  const src = String(text ?? "");
  const terms = String(query ?? "").split(/\s+/).map((t) => t.replace(/^["']+|["']+$/g, ""))
    .filter((t) => t.length >= 2).map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  if (!src || !terms.length) return [{ text: src, hit: false }];
  const re = new RegExp(`(${terms.join("|")})`, "gi");
  return src.split(re).map((p, i) => ({ text: p, hit: i % 2 === 1 })).filter((p) => p.text !== "");
}

/** Accepts [..], {results|pages|items|hits:[..], total}. */
export function normalizeResults(data) {
  const list = Array.isArray(data) ? data : data?.results ?? data?.pages ?? data?.items ?? data?.hits ?? [];
  const items = (Array.isArray(list) ? list : []).filter((r) => r && typeof r === "object");
  const total = Number(data?.total ?? data?.count ?? data?.total_hits);
  return { items, total: Number.isFinite(total) ? total : items.length };
}

/** Accepts ["a.com"], [{host, pages}], {hosts:[...]} or {"a.com": 12}. */
export function normalizeHosts(data) {
  let list = Array.isArray(data) ? data : data?.hosts ?? data?.items ?? data?.results;
  if (!Array.isArray(list)) {
    list = data && typeof data === "object"
      ? Object.entries(data).filter(([, v]) => typeof v === "number").map(([host, pages]) => ({ host, pages }))
      : [];
  }
  return list.map((h) => typeof h === "string"
    ? { host: h, pages: null }
    : { host: h.host ?? h.name ?? h.domain ?? "", pages: h.pages ?? h.count ?? h.page_count ?? h.indexed_pages ?? null })
    .filter((h) => h.host);
}

/** Link lists arrive as strings or {url|href|target|source, text}. */
export function normalizeLinks(data) {
  const list = Array.isArray(data) ? data : data?.links ?? data?.items ?? data?.results ?? [];
  return (Array.isArray(list) ? list : []).map((l) => typeof l === "string"
    ? { url: l, text: "" }
    : { url: l?.url ?? l?.href ?? l?.target ?? l?.source ?? l?.to ?? l?.from ?? "", text: l?.text ?? l?.anchor ?? "" })
    .filter((l) => l.url);
}

function listOf(data, ...keys) {
  if (Array.isArray(data)) return data;
  for (const k of keys) if (Array.isArray(data?.[k])) return data[k];
  return [];
}

function snapId(s, i) { return String(s?.id ?? s?.snapshot_id ?? s?.captured_at ?? s?.indexed_at ?? i); }

function ensureStyle() {
  if (document.getElementById(STYLE_ID)) return;
  const s = document.createElement("style");
  s.id = STYLE_ID;
  s.textContent = CSS;
  document.head.append(s);
}

function marked(text, query) {
  return highlightParts(text, query).map((p) => p.hit ? el("mark", { text: p.text }) : p.text);
}

function errNotice(e, what) {
  return el("div", {
    class: "notice " + (isModuleMissing(e) ? "notice-warn" : "notice-err"),
    text: isModuleMissing(e) ? NOT_LOADED : `Failed to load ${what}: ${e.message}`,
  });
}

function extLink(url, label, cls) {
  const href = safeHref(url);
  return href
    ? el("a", { href, target: "_blank", rel: "noopener noreferrer", class: cls, text: label ?? url })
    : el("span", { class: cls, text: label ?? String(url ?? "") });
}

/** Generic key/value table; nested values are JSON-encoded. */
function kvTable(obj) {
  const rows = Object.entries(obj || {}).map(([k, v]) => el("tr", {}, [
    el("td", { class: "mono small", text: k }),
    el("td", { class: "mono small", text: v == null ? "-" : typeof v === "object" ? JSON.stringify(v) : String(v) }),
  ]));
  return rows.length
    ? el("table", { class: "tbl sr-kv" }, el("tbody", {}, rows))
    : el("div", { class: "muted small", text: "none" });
}

/* ------------------------------------------------------------------- tab */

export async function renderSearch(view) {
  ensureStyle();

  let alive = true;
  let hosts = [];
  let category = "";
  let lastQuery = "";
  let searchSeq = 0;
  let panelSeq = 0;
  let crawlTimer = null;
  let selectedRow = null;
  let drawer = null;

  /* ---------------------------------------------------------- top bar */
  const qInput = el("input", { type: "search", placeholder: "Search the crawled index…",
    "aria-label": "Search query", autocomplete: "off",
    onkeydown: (e) => { if (e.key === "Enter") runSearch(); } });
  const hostSel = el("select", { "aria-label": "Host filter" }, el("option", { value: "", text: "All hosts" }));
  const searchBtn = el("button", { class: "btn btn-primary", type: "button", text: "Search", onclick: () => runSearch() });
  const chips = el("div", { class: "chip-set sr-cats" }, [
    el("span", { class: "muted small", text: "category" }),
    ...CATEGORIES.map((c) => el("span", { class: "chip", role: "button", tabindex: "0", dataset: { cat: c }, text: c,
      onclick: () => pickCategory(c),
      onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pickCategory(c); } } })),
  ]);

  function pickCategory(c) {
    category = category === c ? "" : c;           // single-select; click again to clear
    for (const ch of chips.querySelectorAll(".chip")) {
      const on = ch.dataset.cat === category;
      ch.classList.toggle("on", on);
      ch.setAttribute("aria-pressed", String(on));
    }
    if (lastQuery || hostSel.value || category) runSearch();
  }

  /* ------------------------------------------------------ crawl panel */
  const seeds = el("input", { type: "text", class: "mono", placeholder: "https://example.com, https://docs.example.com" });
  const maxPages = el("input", { type: "number", min: "1", value: "500" });
  const maxDepth = el("input", { type: "number", min: "0", value: "3" });
  const robots = el("input", { type: "checkbox", checked: true });
  const subs = el("input", { type: "checkbox" });
  const crawlBtn = el("button", { class: "btn btn-primary", type: "button", text: "Start crawl", onclick: startCrawl });
  const crawlStatus = el("span", { class: "muted small", "aria-live": "polite" });
  const crawlPanel = el("details", { class: "panel sr-crawl" }, [
    el("summary", { text: "Start crawl" }),
    el("div", { class: "form-grid" }, [
      el("label", { class: "fld" }, [el("span", { class: "req", text: "seeds (comma-separated URLs or hosts)" }), seeds]),
      el("div", { class: "form-row" }, [
        el("label", { class: "fld" }, [el("span", { text: "max pages" }), maxPages]),
        el("label", { class: "fld" }, [el("span", { text: "max depth" }), maxDepth]),
      ]),
      el("div", { class: "btn-row" }, [
        el("label", { class: "check" }, [robots, el("span", { text: "respect robots.txt" })]),
        el("label", { class: "check" }, [subs, el("span", { text: "include subdomains" })]),
      ]),
      el("div", { class: "btn-row", style: "align-items:center" }, [crawlBtn, crawlStatus]),
    ]),
  ]);

  function setCrawlStatus(text, spin) {
    clear(crawlStatus);
    if (spin) crawlStatus.append(el("span", { class: "spin", style: "margin-right:6px;vertical-align:middle" }));
    crawlStatus.append(text);
  }

  async function startCrawl() {
    const list = seeds.value.split(/[,\n]+/).map((s) => s.trim()).filter(Boolean);
    if (!list.length) { toast("Enter at least one seed", "err"); return; }
    crawlBtn.disabled = true;
    setCrawlStatus("starting…", true);
    try {
      const res = await apiPost("/api/search/crawl", {
        seeds: list,
        max_pages: Math.max(1, parseInt(maxPages.value, 10) || 500),
        max_depth: Math.max(0, parseInt(maxDepth.value, 10) || 0),
        respect_robots: robots.checked,
        include_subdomains: subs.checked,
      });
      if (!alive) return;
      const jobId = res?.job_id ?? res?.id ?? res?.jobId;
      if (jobId == null) return crawlDone(res?.result ?? res);
      pollCrawl(jobId);
    } catch (e) {
      crawlBtn.disabled = false;
      const detail = e.body?.detail ?? e.body?.error;
      setCrawlStatus(isModuleMissing(e) ? NOT_LOADED
        : `crawl rejected: ${typeof detail === "string" ? detail : e.message}`, false);
      toast(isModuleMissing(e) ? NOT_LOADED : "Crawl failed to start", "err");
    }
  }

  /* Cancellable poller (app.js pollJob can't be stopped on tab switch and
     times out after 5 min, crawls can run longer). */
  function pollCrawl(jobId) {
    let misses = 0;
    const tick = async () => {
      if (!alive) return;
      try {
        const job = await apiGet(`/api/jobs/${encodeURIComponent(jobId)}`);
        if (!alive) return;
        misses = 0;
        const st = String(job.status || "").toLowerCase();
        if (["done", "complete", "completed", "finished"].includes(st)) return crawlDone(job.result ?? job);
        if (["error", "failed"].includes(st)) {
          crawlBtn.disabled = false;
          setCrawlStatus(`crawl failed: ${job.error || "unknown error"}`, false);
          toast("Crawl failed", "err");
          return;
        }
        const r = job.result || {};
        const n = job.pages_indexed ?? r.pages_indexed ?? r.indexed ?? null;
        setCrawlStatus(`job ${jobId}, ${st || "running"}`
          + (job.progress != null ? ` · ${job.progress}%` : "")
          + (n != null ? ` · ${n} pages` : ""), true);
      } catch (e) {
        if (!alive) return;
        if (e.notFound || ++misses >= 5) {
          crawlBtn.disabled = false;
          setCrawlStatus(e.notFound ? `job ${jobId} not found` : "lost contact with the job, check Dashboard", false);
          return;
        }
      }
      crawlTimer = setTimeout(tick, 1500);
    };
    tick();
  }

  async function crawlDone(result) {
    crawlBtn.disabled = false;
    const n = result?.pages_indexed ?? result?.indexed ?? result?.pages ?? null;
    setCrawlStatus(`crawl finished${typeof n === "number" ? `, ${n} pages indexed` : ""}`, false);
    toast("Crawl finished", "ok");
    await loadHosts();
    if (alive && (lastQuery || hostSel.value || category)) runSearch();
  }

  /* ---------------------------------------------------------- results */
  const metaLine = el("div", { class: "sr-meta-line", "aria-live": "polite" });
  const results = el("div", {});

  view.append(
    el("div", { class: "page-head" }, [
      el("h1", { text: "Search" }),
      el("span", { class: "sub", text: "keyword search over the crawled index" }),
    ]),
    el("div", { class: "panel" }, [el("div", { class: "sr-bar" }, [qInput, hostSel, searchBtn]), chips]),
    crawlPanel, metaLine, results,
  );

  function showIdle() {
    clear(results);
    metaLine.textContent = "";
    results.append(el("div", { class: "empty", text: hosts.length
      ? "Enter a query, or pick a host or category to browse the index."
      : EMPTY_INDEX }));
  }

  async function loadHosts() {
    try {
      const list = normalizeHosts(await apiGet("/api/search/hosts"));
      if (!alive) return;
      hosts = list;
      const keep = hostSel.value;
      clear(hostSel).append(el("option", { value: "", text: `All hosts (${hosts.length})` }));
      for (const h of hosts) {
        hostSel.append(el("option", { value: h.host, text: h.pages != null ? `${h.host} (${h.pages})` : h.host }));
      }
      if (hosts.some((h) => h.host === keep)) hostSel.value = keep;
      if (!hosts.length) crawlPanel.open = true;
      return true;
    } catch (e) {
      if (!alive) return;
      hosts = [];
      clear(results).append(errNotice(e, "hosts"));
      metaLine.textContent = "";
      return false;
    }
  }

  async function runSearch() {
    const q = qInput.value.trim();
    const host = hostSel.value;
    if (!q && !host && !category) { toast("Enter a query or pick a filter", "err"); return; }
    const my = ++searchSeq;
    lastQuery = q;
    closeDrawer();
    searchBtn.disabled = true;
    clear(metaLine).append(el("span", { class: "spin", style: "margin-right:6px;vertical-align:middle" }), "searching…");
    const started = performance.now();
    try {
      const body = { q, limit: RESULT_LIMIT };
      if (host) body.host = host;
      if (category) body.category = category;
      const { items, total } = normalizeResults(await apiPost("/api/search/query", body));
      if (!alive || my !== searchSeq) return;
      clear(results);
      const secs = ((performance.now() - started) / 1000).toFixed(2);
      metaLine.textContent = items.length
        ? `${total > items.length ? `showing ${items.length} of ${total}` : items.length} result${total === 1 ? "" : "s"} (${secs} s)`
        : "";
      if (!items.length) {
        results.append(el("div", { class: "empty", text: hosts.length
          ? `No pages match${q ? ` “${q}”` : ""}${host ? ` on ${host}` : ""}${category ? ` in category ${category}` : ""}.`
          : EMPTY_INDEX }));
        return;
      }
      for (const page of items) results.append(resultRow(page, q));
    } catch (e) {
      if (!alive || my !== searchSeq) return;
      metaLine.textContent = "";
      clear(results).append(errNotice(e, "results"));
    } finally {
      if (alive && my === searchSeq) searchBtn.disabled = false;
    }
  }

  function chipRow(page) {
    const cat = String(page.category || "other").toLowerCase();
    const code = Number(page.status_code);
    const out = [el("span", { class: `tag sr-cat sr-cat-${CATEGORIES.includes(cat) ? cat : "other"}`, text: cat })];
    if (page.status_code != null) {
      out.push(el("span", { class: `tag sr-st-${Math.floor(code / 100)}`, title: "HTTP status", text: String(page.status_code) }));
    }
    if (page.authentication_required) {
      out.push(el("span", { class: "tag sr-auth", title: "Authentication required", text: "🔒 auth required" }));
    }
    if (page.body_size != null) out.push(el("span", { class: "tag", title: "Body size", text: fmtBytes(page.body_size) }));
    if (page.last_seen_at) out.push(el("span", { class: "tag", title: "Last seen", text: "seen " + fmtTime(page.last_seen_at) }));
    return el("div", { class: "sr-chips" }, out);
  }

  function resultRow(page, q) {
    const href = safeHref(page.url);
    const title = el(href ? "a" : "span", {
      class: "t", href, target: href ? "_blank" : null, rel: href ? "noopener noreferrer" : null,
      onclick: (e) => e.stopPropagation(),          // title opens the page, the row opens the panel
    }, marked(page.title || page.url || "(untitled)", q));
    const row = el("div", {
      class: "sr-result", role: "button", tabindex: "0", "aria-label": `Details for ${page.title || page.url}`,
      onclick: () => openDrawer(page, row),
      onkeydown: (e) => { if (e.target === row && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); openDrawer(page, row); } },
    }, [
      el("div", {}, title),
      el("div", { class: "u", text: page.url || "" }),
      page.content_preview ? el("div", { class: "s" }, marked(page.content_preview, q)) : null,
      chipRow(page),
    ]);
    return row;
  }

  /* ----------------------------------------------------------- drawer */
  function closeDrawer() {
    panelSeq++;
    if (drawer) { drawer.remove(); drawer = null; }
    if (selectedRow) { selectedRow.classList.remove("sel"); selectedRow = null; }
  }

  function section(title, body) {
    return el("div", { class: "sr-sec" }, [el("h3", { text: title }), body]);
  }

  function openDrawer(page, row) {
    closeDrawer();
    const my = panelSeq;
    const live = () => alive && my === panelSeq;
    selectedRow = row;
    row.classList.add("sel");
    const url = page.url || "";
    const qs = "url=" + encodeURIComponent(url);

    const recordPre = el("div", { class: "pre-panel", text: JSON.stringify(page, null, 2) });
    const metaBox = el("div", {}, el("span", { class: "muted small", text: "loading…" }));
    const linksBox = el("div", {});
    const snapBox = el("div", {}, el("span", { class: "muted small", text: "loading…" }));
    const obsBox = el("div", { class: "stack" });
    const closeBtn = el("button", { class: "btn btn-sm btn-ghost", type: "button", "aria-label": "Close details",
      text: "✕", onclick: () => { closeDrawer(); row.focus(); } });

    drawer = el("aside", { class: "sr-drawer", role: "dialog", "aria-label": "Page details" }, [
      el("div", { class: "sr-drawer-head" }, [
        el("div", { style: "min-width:0" }, [
          el("h2", { text: page.title || url || "(untitled)" }),
          extLink(url, url, "mono small"),
          chipRow(page),
        ]),
        closeBtn,
      ]),
      el("div", { class: "sr-drawer-body" }, [
        section("Observations", obsBox),
        section("Links", linksBox),
        section("Snapshot history", snapBox),
        section("Metadata", metaBox),
        section("Page record", recordPre),
      ]),
    ]);
    view.append(drawer);
    closeBtn.focus();

    /* full record, falls back to the search hit if the endpoint is absent */
    apiGet(`/api/search/page?${qs}`).then((full) => {
      if (live() && full && typeof full === "object") recordPre.textContent = JSON.stringify(full.page ?? full, null, 2);
    }).catch(() => {});

    apiGet(`/api/search/metadata?${qs}`).then((m) => {
      if (live()) clear(metaBox).append(kvTable(m?.metadata ?? m));
    }).catch((e) => { if (live()) clear(metaBox).append(errNotice(e, "metadata")); });

    buildLinks(linksBox, page, qs, live);
    buildSnapshots(snapBox, url, qs, live);
    buildObservations(obsBox, page, live);
  }

  function buildLinks(box, page, qs, live) {
    const listHost = el("div", {});
    let shown = null;
    const outKnown = page.internal_links != null || page.external_links != null
      ? (Number(page.internal_links) || 0) + (Number(page.external_links) || 0) : null;
    const mk = (dir, label, count) => {
      const btn = el("button", { class: "btn btn-sm", type: "button", "aria-expanded": "false",
        text: `${label} (${count ?? "…"})`, onclick: () => toggle(dir) });
      return { btn, label, data: null, error: null };
    };
    const dirs = { out: mk("out", "Links out", outKnown), in: mk("in", "Links in", null) };

    function paint() {
      for (const [d, s] of Object.entries(dirs)) s.btn.setAttribute("aria-expanded", String(shown === d));
      clear(listHost);
      if (!shown) return;
      const s = dirs[shown];
      if (s.error) { listHost.append(el("div", { style: "margin-top:8px" }, errNotice(s.error, "links"))); return; }
      if (!s.data) { listHost.append(el("div", { class: "muted small", style: "margin-top:8px", text: "loading…" })); return; }
      if (!s.data.length) { listHost.append(el("div", { class: "muted small", style: "margin-top:8px", text: "no links" })); return; }
      listHost.append(el("ul", { class: "sr-links" }, s.data.slice(0, LIST_CAP).map((l) =>
        el("li", {}, [extLink(l.url), l.text ? el("span", { class: "muted", text: `  ${l.text}` }) : null]))));
      if (s.data.length > LIST_CAP) {
        listHost.append(el("div", { class: "muted small", text: `showing first ${LIST_CAP} of ${s.data.length}` }));
      }
    }
    function toggle(dir) { shown = shown === dir ? null : dir; paint(); }

    for (const [dir, s] of Object.entries(dirs)) {
      apiGet(`/api/search/links?${qs}&direction=${dir}`).then((d) => {
        if (!live()) return;
        s.data = normalizeLinks(d);
        s.btn.textContent = `${s.label} (${d?.total ?? d?.count ?? s.data.length})`;
        paint();
      }).catch((e) => {
        if (!live()) return;
        s.error = e;
        if (dir === "in" || outKnown == null) s.btn.textContent = `${s.label} (?)`;
        paint();
      });
    }
    box.append(el("div", { class: "btn-row" }, [dirs.out.btn, dirs.in.btn]));
    if (outKnown != null) {
      box.append(el("div", { class: "muted small", style: "margin-top:6px",
        text: `${page.internal_links ?? 0} internal · ${page.external_links ?? 0} external` }));
    }
    box.append(listHost);
  }

  function buildSnapshots(box, url, qs, live) {
    apiGet(`/api/search/snapshots?${qs}`).then((data) => {
      if (!live()) return;
      const snaps = listOf(data, "snapshots", "items", "results");
      clear(box);
      if (!snaps.length) { box.append(el("div", { class: "muted small", text: "no snapshots recorded" })); return; }
      const picked = [];                                   // at most two, oldest pick dropped
      const out = el("div", { style: "margin-top:10px" });
      const cmpBtn = el("button", { class: "btn btn-sm", type: "button", disabled: true, text: "Compare", onclick: compare });
      const hint = el("span", { class: "muted small", text: snaps.length < 2 ? "needs two snapshots" : "select two snapshots" });
      const boxes = snaps.map((s, i) => {
        const cb = el("input", { type: "checkbox", "aria-label": `Select snapshot ${snapId(s, i)}`, onchange: () => {
          if (cb.checked) { picked.push(i); if (picked.length > 2) boxes[picked.shift()].checked = false; }
          else picked.splice(picked.indexOf(i), 1);
          cmpBtn.disabled = picked.length !== 2;
          hint.textContent = picked.length === 2 ? "" : "select two snapshots";
        } });
        return cb;
      });
      box.append(
        ...snaps.map((s, i) => el("label", { class: "sr-snap" }, [
          boxes[i],
          el("span", { text: fmtTime(s.captured_at ?? s.indexed_at ?? s.timestamp ?? s.created_at) }),
          s.status_code != null ? el("span", { class: "tag", text: String(s.status_code) }) : null,
          s.body_size != null ? el("span", { class: "tag", text: fmtBytes(s.body_size) }) : null,
          s.content_hash ? el("span", { class: "mono small muted", title: s.content_hash,
            text: String(s.content_hash).replace(/^sha256:/, "").slice(0, 12) }) : null,
        ])),
        el("div", { class: "btn-row", style: "margin-top:8px;align-items:center" }, [cmpBtn, hint]),
        out,
      );

      async function compare() {
        const [a, b] = picked.slice().sort((x, y) => x - y).map((i) => snapId(snaps[i], i));
        cmpBtn.disabled = true;
        clear(out).append(el("span", { class: "spin" }));
        try {
          const diff = await apiPost("/api/search/compare_snapshots", { url, snapshot_a: a, snapshot_b: b });
          if (live()) clear(out).append(diffSummary(diff));
        } catch (e) {
          if (live()) clear(out).append(errNotice(e, "comparison"));
        } finally { cmpBtn.disabled = picked.length !== 2; }
      }
    }).catch((e) => { if (live()) clear(box).append(errNotice(e, "snapshots")); });
  }

  function diffSummary(diff) {
    const d = diff?.diff && typeof diff.diff === "object" ? diff.diff : diff || {};
    const parts = [];
    if (typeof d.changed === "boolean") {
      parts.push(el("span", { class: `pill pill-${d.changed ? "amber" : "green"}` },
        el("span", { class: "pill-txt", text: d.changed ? "content changed" : "no change" })));
    }
    if (typeof d.summary === "string" && d.summary) parts.push(el("div", { text: d.summary }));
    const scalars = {}, blocks = [];
    for (const [k, v] of Object.entries(d)) {
      if (k === "summary" || k === "changed") continue;
      if (v != null && typeof v === "object") blocks.push([k, v]); else scalars[k] = v;
    }
    if (Object.keys(scalars).length) parts.push(kvTable(scalars));
    for (const [k, v] of blocks) {
      const text = Array.isArray(v) && v.every((x) => typeof x === "string") ? v.join("\n") : JSON.stringify(v, null, 2);
      parts.push(el("div", {}, [
        el("div", { class: "muted small", text: `${k}${Array.isArray(v) ? ` (${v.length})` : ""}` }),
        el("div", { class: "pre-panel", style: "max-height:180px", text: text.length > 6000 ? text.slice(0, 6000) + "\n…" : text }),
      ]));
    }
    if (!parts.length) parts.push(el("div", { class: "muted small", text: "comparison returned no details" }));
    return el("div", { class: "stack" }, parts);
  }

  function buildObservations(box, page, live) {
    const existing = el("div", { class: "stack" });
    const formHost = el("div", {});
    const openBtn = el("button", { class: "btn btn-sm btn-primary", type: "button", text: "Save observation", onclick: showForm });
    box.append(existing, el("div", {}, openBtn), formHost);

    function loadExisting() {
      if (!page.host) return;
      apiGet(`/api/search/findings?host=${encodeURIComponent(page.host)}`).then((data) => {
        if (!live()) return;
        const mine = listOf(data, "findings", "items", "results").filter((f) => !f.url || f.url === page.url);
        clear(existing);
        for (const f of mine) {
          existing.append(el("div", { class: "sr-obs" }, [
            el("div", { class: "sr-chips", style: "margin:0 0 3px" }, [
              el("span", { class: sevClass(f.severity), text: f.severity || "info" }),
              f.category ? el("span", { class: "tag", text: f.category }) : null,
              f.created_at ? el("span", { class: "muted small", text: fmtTime(f.created_at) }) : null,
            ]),
            el("div", { text: f.observation ?? f.text ?? f.note ?? "" }),
          ]));
        }
      }).catch(() => {});                                   // list is optional context
    }

    function showForm() {
      openBtn.disabled = true;
      const text = el("textarea", { placeholder: "What did you observe on this page, and why does it matter?" });
      const sev = el("select", {}, SEVERITIES.map((s) => el("option", { value: s, text: s })));
      sev.value = "info";
      const cat = el("select", {}, OBS_CATEGORIES.map(([v, l]) => el("option", { value: v, text: l })));
      const save = el("button", { class: "btn btn-primary btn-sm", type: "button", text: "Save", onclick: submit });
      const cancel = el("button", { class: "btn btn-sm btn-ghost", type: "button", text: "Cancel", onclick: hide });
      clear(formHost).append(el("div", { class: "form-grid", style: "margin-top:10px" }, [
        el("label", { class: "fld" }, [el("span", { class: "req", text: "observation" }), text]),
        el("div", { class: "form-row" }, [
          el("label", { class: "fld" }, [el("span", { text: "severity" }), sev]),
          el("label", { class: "fld" }, [el("span", { text: "category" }), cat]),
        ]),
        el("div", { class: "btn-row" }, [save, cancel]),
      ]));
      text.focus();

      function hide() { clear(formHost); openBtn.disabled = false; }
      async function submit() {
        const observation = text.value.trim();
        if (!observation) { toast("Write the observation first", "err"); text.focus(); return; }
        save.disabled = true;
        try {
          await apiPost("/api/search/findings", {
            url: page.url, host: page.host, page_id: page.id,
            observation, severity: sev.value, category: cat.value,
          });
          toast("Observation saved", "ok");
          if (live()) { hide(); loadExisting(); }
        } catch (e) {
          save.disabled = false;
          toast(isModuleMissing(e) ? NOT_LOADED : "Save failed: " + e.message, "err");
        }
      }
    }
    loadExisting();
  }

  /* -------------------------------------------------------------- boot */
  const onKey = (e) => {
    if (e.key === "Escape" && drawer) { const r = selectedRow; closeDrawer(); r?.focus(); }
  };
  document.addEventListener("keydown", onKey);

  if (await loadHosts()) showIdle();
  qInput.focus();

  return () => {
    alive = false;
    clearTimeout(crawlTimer);
    document.removeEventListener("keydown", onKey);
    closeDrawer();
  };
}
