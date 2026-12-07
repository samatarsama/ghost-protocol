/* Dorks tab, browse the curated Google/Bing dork catalog, filter by category,
   severity and search, build per-domain query URLs, and export a selected
   bundle as a clickable HTML file.

   Backend: /api/dorks/* (categories, search, {id}, build, build_category,
   export). Nothing is fetched here, the catalog only builds search URLs;
   the actual search runs when the operator clicks a link in their browser.

   This tab is self-contained: register it in app.js ROUTES + index.html nav
   (see README_dorks.md). To avoid any edit to app.js it also self-registers
   on window and renders on the #dorks hash if the core router doesn't know it. */

import { apiGet, apiPost, el, clear, state, toast, sevClass, isModuleMissing, API_BASE } from "/app.js";

const SEVERITIES = ["info", "low", "medium", "high"];

/* ------------------------------------------------------------ tab state */
const T = {
  categories: [],
  activeCategory: null,   // slug or null = all
  q: "",
  severity: null,         // one of SEVERITIES or null
  domain: "",
  engine: "both",
  selected: new Map(),    // id -> dork (for export bundle)
  expanded: new Set(),    // ids currently expanded
};

/* ---------------------------------------------- scoped styles (injected) --
   The dk-* layout classes aren't in the shared style.css (owned elsewhere),
   so this tab injects its own small stylesheet once. Severity colors reuse
   the shared .sev / .sev-* classes. */
function injectStyles() {
  if (document.getElementById("dk-styles")) return;
  const css = `
  .dk-layout{display:grid;grid-template-columns:230px 1fr;gap:var(--gap,14px);align-items:start;margin-top:var(--gap,14px);}
  #dk-cats{padding:10px;}
  .dk-cat{display:flex;align-items:center;justify-content:space-between;gap:8px;
    padding:6px 9px;border-radius:6px;color:var(--fg-dim,#c9d1d9);text-decoration:none;font-size:12.5px;cursor:pointer;}
  .dk-cat:hover{background:var(--panel-alt,#1b2029);}
  .dk-cat.active{background:var(--accent-dim,#1f2d44);color:var(--fg,#fff);}
  .dk-cat-name{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}
  .dk-cat-count{flex:none;}
  .sev-chip{text-transform:uppercase;letter-spacing:.4px;}
  .dk-card{border:1px solid var(--border-soft,#2d333b);border-radius:8px;margin:7px 0;overflow:hidden;background:var(--panel,#161b22);}
  .dk-card.open{border-color:var(--accent,#4f8bff);}
  .dk-head{display:flex;align-items:center;gap:9px;padding:9px 11px;cursor:pointer;}
  .dk-head:hover{background:var(--panel-alt,#1b2029);}
  .dk-head input[type=checkbox]{flex:none;}
  .dk-title{font-weight:600;font-size:13px;flex:1;}
  .dk-tags{display:flex;gap:4px;flex-wrap:wrap;max-width:45%;justify-content:flex-end;}
  .dk-caret{flex:none;color:var(--fg-muted,#8b949e);width:1em;text-align:center;}
  .dk-body{padding:4px 12px 12px 12px;border-top:1px solid var(--border-soft,#2d333b);}
  .dk-desc{color:var(--fg-dim,#c9d1d9);font-size:12.5px;margin:8px 0;}
  .dk-qrow{margin:8px 0;}
  .dk-qrow .pre-panel{margin-top:5px;}
  .dk-selbar{display:flex;align-items:center;justify-content:space-between;gap:10px;
    margin-top:var(--gap,14px);position:sticky;bottom:10px;}
  .dk-selbar.active{border-color:var(--accent,#4f8bff);}
  select.mono{background:var(--bg,#0d1117);color:var(--fg,#fff);border:1px solid var(--border,#2d333b);
    border-radius:6px;padding:6px 8px;}
  @media (max-width:760px){.dk-layout{grid-template-columns:1fr;}}
  `;
  const style = el("style", { id: "dk-styles", text: css });
  document.head.appendChild(style);
}

/* ------------------------------------------------------------- entry point */
export async function renderDorks(view) {
  injectStyles();
  T.selected = new Map();
  T.expanded = new Set();

  view.append(el("div", { class: "page-head" }, [
    el("h1", { text: "Dorks" }),
    el("span", { class: "sub", text: "curated Google/Bing recon queries" }),
  ]));

  // Target domain + engine controls
  view.append(buildTargetBar());

  // Two-column body: categories | (filters + list)
  const catList = el("div", { id: "dk-cats", class: "panel", style: "align-self:start" });
  const main = el("div", {}, [buildFilterBar(), el("div", { id: "dk-list", class: "panel" })]);
  view.append(el("div", { class: "dk-layout" }, [catList, main]));

  // Bottom selection bar
  view.append(buildSelectionBar());

  // Load categories + prefill domain from scope, then first render
  await Promise.all([loadCategories(), prefillDomain()]);
  await refreshList();
}

/* ------------------------------------------------------------- target bar */
function buildTargetBar() {
  const domain = el("input", {
    type: "text", class: "mono", id: "dk-domain", placeholder: "example.com (optional)",
    value: T.domain,
    oninput: (e) => { T.domain = e.target.value.trim(); },
    onchange: () => refreshList(),
  });
  const engine = el("select", {
    id: "dk-engine", class: "mono",
    onchange: (e) => { T.engine = e.target.value; refreshList(); },
  }, [
    el("option", { value: "both", text: "Google + Bing" }),
    el("option", { value: "google", text: "Google" }),
    el("option", { value: "bing", text: "Bing" }),
  ]);

  return el("div", { class: "panel" }, [
    el("div", { class: "form-row" }, [
      el("label", { class: "fld", style: "flex:2" }, [
        el("span", { text: "target domain" }),
        domain,
      ]),
      el("label", { class: "fld" }, [
        el("span", { text: "engine" }),
        engine,
      ]),
      el("div", { style: "align-self:end" },
        el("span", { class: "muted small",
          text: "empty = show raw {d} templates; only targetless dorks get live links" })),
    ]),
  ]);
}

/* ------------------------------------------------------------- filter bar */
function buildFilterBar() {
  const searchIn = el("input", {
    type: "text", class: "mono", id: "dk-search", placeholder: "search title, tag, query…",
    oninput: debounce((e) => { T.q = e.target.value.trim(); refreshList(); }, 220),
  });
  const chips = el("div", { class: "chip-set" }, SEVERITIES.map((s) => {
    const c = el("span", {
      class: "chip sev-chip", dataset: { sev: s }, text: s,
      onclick: () => {
        T.severity = T.severity === s ? null : s;
        chips.querySelectorAll(".chip").forEach((x) =>
          x.classList.toggle("on", x.dataset.sev === T.severity));
        refreshList();
      },
    });
    return c;
  }));

  return el("div", { class: "panel" }, [
    el("div", { class: "form-row" }, [
      el("label", { class: "fld", style: "flex:2" }, [
        el("span", { text: "search" }), searchIn,
      ]),
      el("div", {}, [
        el("span", { class: "muted small", text: "severity" }),
        el("div", { style: "margin-top:5px" }, chips),
      ]),
    ]),
  ]);
}

/* --------------------------------------------------------- selection bar */
function buildSelectionBar() {
  const bar = el("div", { class: "panel dk-selbar", id: "dk-selbar" }, [
    el("span", { class: "muted small", id: "dk-selcount", text: "0 dorks selected" }),
    el("div", { class: "btn-row" }, [
      el("button", { class: "btn btn-sm", id: "dk-clearsel", text: "Clear",
        onclick: () => { T.selected.clear(); syncSelection(); refreshList(); } }),
      el("button", { class: "btn btn-sm btn-primary", id: "dk-export",
        text: "Export selected as HTML", onclick: exportSelected }),
    ]),
  ]);
  return bar;
}

/* -------------------------------------------------------------- data load */
async function loadCategories() {
  try {
    T.categories = await apiGet("/api/dorks/categories");
  } catch (e) {
    T.categories = [];
    const host = document.getElementById("dk-cats");
    if (host) {
      clear(host);
      host.append(el("div", {
        class: "notice " + (isModuleMissing(e) ? "notice-warn" : "notice-err"),
        text: isModuleMissing(e) ? "dorks module not loaded yet" : "failed to load categories",
      }));
    }
    return;
  }
  renderCategories();
}

function renderCategories() {
  const host = document.getElementById("dk-cats");
  if (!host) return;
  clear(host);
  host.append(el("h2", { text: "Categories" }));

  const total = T.categories.reduce((n, c) => n + (c.count || 0), 0);
  const mkRow = (slug, name, count, desc) => {
    const active = T.activeCategory === slug;
    return el("a", {
      class: "dk-cat" + (active ? " active" : ""), href: "javascript:void 0",
      title: desc || "",
      onclick: () => { T.activeCategory = slug; renderCategories(); refreshList(); },
    }, [
      el("span", { class: "dk-cat-name", text: name }),
      el("span", { class: "dk-cat-count tag", text: String(count) }),
    ]);
  };

  host.append(mkRow(null, "All categories", total, "Every dork in the catalog"));
  for (const c of T.categories) {
    host.append(mkRow(c.slug, c.name, c.count, c.description));
  }
}

async function prefillDomain() {
  try {
    const s = await apiGet("/api/scope");
    const hosts = s && s.scope && Array.isArray(s.scope.hosts) ? s.scope.hosts : [];
    // Prefer a hostname-looking entry over a bare IP/CIDR as a convenience.
    const pick = hosts.find((h) => /[a-z]/i.test(h) && !h.includes("/")) || hosts[0];
    if (pick && !T.domain) {
      T.domain = pick;
      const input = document.getElementById("dk-domain");
      if (input) input.value = pick;
    }
  } catch { /* no scope / endpoint, leave domain empty */ }
}

/* --------------------------------------------------------------- the list */
async function refreshList() {
  const host = document.getElementById("dk-list");
  if (!host) return;
  clear(host);
  host.append(el("div", { class: "row-between" }, [
    el("h2", { text: "Dorks" }),
    el("span", { class: "muted small", id: "dk-liststatus", text: "loading…" }),
  ]));
  const body = el("div", { id: "dk-listbody" });
  host.append(body);

  let data;
  try {
    const params = new URLSearchParams({ page_size: "500" });
    if (T.q) params.set("q", T.q);
    if (T.activeCategory) params.set("category", T.activeCategory);
    if (T.severity) params.set("severity", T.severity);
    data = await apiGet("/api/dorks/search?" + params.toString());
  } catch (e) {
    setListStatus("");
    body.append(el("div", {
      class: "notice " + (isModuleMissing(e) ? "notice-warn" : "notice-err"),
      text: isModuleMissing(e) ? "dorks module not loaded yet" : "search failed: " + (e.message || e),
    }));
    return;
  }

  const results = data.results || [];
  setListStatus(`${data.total} dork${data.total === 1 ? "" : "s"}`);
  if (!results.length) {
    body.append(el("div", { class: "empty", text: "no dorks match the current filters" }));
    return;
  }
  for (const d of results) body.append(renderDorkCard(d));
}

function setListStatus(txt) {
  const s = document.getElementById("dk-liststatus");
  if (s) s.textContent = txt;
}

function renderDorkCard(d) {
  const open = T.expanded.has(d.id);
  const checked = T.selected.has(d.id);

  const cb = el("input", {
    type: "checkbox", checked: checked, title: "select for export",
    onclick: (e) => {
      e.stopPropagation();
      if (e.target.checked) T.selected.set(d.id, d);
      else T.selected.delete(d.id);
      syncSelection();
    },
  });

  const head = el("div", { class: "dk-head", onclick: () => toggle(d.id) }, [
    cb,
    el("span", { class: sevClass(d.severity), text: d.severity }),
    el("span", { class: "dk-title", text: d.title }),
    el("span", { class: "dk-tags" }, (d.tags || []).map((t) => el("span", { class: "tag", text: t }))),
    el("span", { class: "dk-caret", text: open ? "▾" : "▸" }),
  ]);

  const card = el("div", { class: "dk-card" + (open ? " open" : ""), dataset: { id: d.id } }, [head]);
  if (open) card.append(renderDorkBody(d));
  return card;
}

function toggle(id) {
  if (T.expanded.has(id)) T.expanded.delete(id);
  else T.expanded.add(id);
  // re-render just this card
  const card = document.querySelector(`.dk-card[data-id="${CSS.escape(id)}"]`);
  if (!card) return refreshList();
  const open = T.expanded.has(id);
  card.classList.toggle("open", open);
  // remove old body
  [...card.children].slice(1).forEach((c) => c.remove());
  card.querySelector(".dk-caret").textContent = open ? "▾" : "▸";
  if (open) {
    const d = T.catalogCache && T.catalogCache[id];
    if (d) card.append(renderDorkBody(d));
    else loadAndExpand(id, card);
  }
}

async function loadAndExpand(id, card) {
  try {
    const params = new URLSearchParams({ engine: T.engine });
    if (T.domain) params.set("domain", T.domain);
    const d = await apiGet(`/api/dorks/${encodeURIComponent(id)}?` + params.toString());
    card.append(renderDorkBody(d));
  } catch (e) {
    card.append(el("div", { class: "notice notice-err",
      text: e.status === 403 ? "target domain is out of scope" : "failed to build queries" }));
  }
}

function renderDorkBody(d) {
  const body = el("div", { class: "dk-body" });
  body.append(el("p", { class: "dk-desc", text: d.description }));

  // Build queries locally: prefer server-provided queries, else synthesize
  const queries = d.queries || synthQueries(d);
  for (const q of queries) {
    const row = el("div", { class: "dk-qrow" });
    row.append(el("div", { class: "row-between" }, [
      el("span", { class: "muted small", text: q.engine_name || q.engine }),
      el("div", { class: "btn-row" }, [
        el("button", { class: "btn btn-sm", text: "Copy",
          onclick: () => copyText(q.query) }),
        q.url
          ? el("a", { class: "btn btn-sm btn-primary", href: q.url, target: "_blank",
              rel: "noopener noreferrer", text: `Run in ${q.engine_name || q.engine}` })
          : el("span", { class: "muted small", text: "set a target to get a link" }),
      ]),
    ]));
    row.append(el("div", { class: "pre-panel", text: q.query }));
    body.append(row);
  }

  body.append(el("div", { class: "btn-row", style: "margin-top:8px" }, [
    el("button", { class: "btn btn-sm", text: T.selected.has(d.id) ? "Remove from engagement" : "Add to current engagement",
      onclick: (e) => {
        if (T.selected.has(d.id)) { T.selected.delete(d.id); e.target.textContent = "Add to current engagement"; }
        else { T.selected.set(d.id, d); e.target.textContent = "Remove from engagement"; }
        syncSelection();
        const cb = e.target.closest(".dk-card").querySelector('input[type="checkbox"]');
        if (cb) cb.checked = T.selected.has(d.id);
      } }),
  ]));
  return body;
}

/* Build client-side query strings if the server didn't include them. */
function synthQueries(d) {
  const engines = T.engine === "both" ? ["google", "bing"] : [T.engine];
  const urls = { google: "https://www.google.com/search?q=", bing: "https://www.bing.com/search?q=" };
  const names = { google: "Google", bing: "Bing" };
  return engines.map((eng) => {
    let tpl = eng === "google" ? d.google_query : d.bing_query;
    let query = tpl;
    const unfilled = query.includes("{d}") || query.includes("{target}");
    if (T.domain) query = query.replaceAll("{d}", T.domain);
    const stillUnfilled = query.includes("{d}") || query.includes("{target}");
    return {
      engine: eng, engine_name: names[eng], query,
      url: stillUnfilled ? null : urls[eng] + encodeURIComponent(query),
    };
  });
}

/* ----------------------------------------------------------- selection ui */
function syncSelection() {
  const c = document.getElementById("dk-selcount");
  if (c) c.textContent = `${T.selected.size} dork${T.selected.size === 1 ? "" : "s"} selected`;
  const bar = document.getElementById("dk-selbar");
  if (bar) bar.classList.toggle("active", T.selected.size > 0);
}

async function exportSelected() {
  if (!T.selected.size) { toast("Select one or more dorks first", "err"); return; }
  const ids = [...T.selected.keys()].join(",");
  const params = new URLSearchParams({ ids, engine: T.engine, format: "html" });
  if (T.domain) params.set("domain", T.domain);
  const url = API_BASE + "/api/dorks/export?" + params.toString();
  // Probe for scope rejection before opening a blank tab.
  try {
    const res = await fetch(url);
    if (res.status === 403) { toast("Target domain is out of scope, cannot export with a live target", "err"); return; }
    if (!res.ok) { toast("Export failed (HTTP " + res.status + ")", "err"); return; }
    const blob = await res.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `dorks_${(T.domain || "catalog").replaceAll(".", "_")}.html`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 4000);
    toast(`Exported ${T.selected.size} dorks`, "ok");
  } catch (e) {
    toast("Export failed: " + (e.message || e), "err");
  }
}

/* ----------------------------------------------------------------- utils */
function copyText(txt) {
  const done = () => toast("Copied", "ok", 1500);
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(txt).then(done, () => fallbackCopy(txt, done));
  } else fallbackCopy(txt, done);
}
function fallbackCopy(txt, done) {
  const ta = el("textarea", { value: txt, style: "position:fixed;opacity:0" });
  document.body.appendChild(ta); ta.select();
  try { document.execCommand("copy"); done(); } catch { toast("Copy failed", "err"); }
  ta.remove();
}
function debounce(fn, ms) {
  let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

/* --------------------------------------------------- self-registration ---
   app.js owns the router; if this tab wasn't added to its ROUTES map we
   still want #dorks to work. Register a lightweight hash handler that renders
   into #view when the core router leaves it empty. No-op if app.js already
   knows the tab (it will have rendered before our handler runs). */
(function selfRegister() {
  if (typeof window === "undefined") return;
  window.__renderDorks = renderDorks;
  const handle = async () => {
    if ((location.hash || "").replace(/^#/, "") !== "dorks") return;
    // give the core router a tick; only take over if it rendered nothing
    setTimeout(async () => {
      const view = document.getElementById("view");
      if (!view) return;
      if (view.querySelector(".page-head h1") &&
          view.querySelector(".page-head h1").textContent === "Dorks") return; // core handled it
      // Mark active nav if present
      document.querySelectorAll("#nav-list a").forEach((a) =>
        a.classList.toggle("active", a.dataset.tab === "dorks"));
      clear(view);
      try { await renderDorks(view); }
      catch (e) { view.append(el("div", { class: "notice notice-err", text: "Failed to render Dorks: " + (e.message || e) })); }
    }, 0);
  };
  window.addEventListener("hashchange", handle);
  window.addEventListener("DOMContentLoaded", handle);
  // If the page is already loaded (module imported late), run once.
  if (document.readyState !== "loading") handle();
})();
