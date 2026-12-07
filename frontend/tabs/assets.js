/* Assets tab, searchable/filterable table of discovered entities with a side
   panel (metadata JSON + an SVG parent-chain tree). "Sweep now" runs the
   cross-module import. GET /api/assets · /{id} · /graph · /stats · POST /import */

import { apiGet, apiPost, apiPatch, el, clear, toast, esc, fmtTime, isModuleMissing } from "/app.js";

const KINDS = ["domain", "subdomain", "ip", "url", "port_service", "component", "email", "api_endpoint", "document"];
const SOURCES = ["subdork", "shodan", "crawler", "owasp", "versions", "ai_recon", "manual"];
const KIND_ICON = {
  domain: "◈", subdomain: "◇", ip: "▣", url: "▸",
  port_service: "⌗", component: "⚙", email: "✉",
  api_endpoint: "⇄", document: "▤",
};
const CONF_COLOR = { low: "var(--fg-dim,#9aa4b2)", medium: "var(--amber,#e0a73a)", high: "var(--green,#36c17a)" };

const CSS = `
.as-wrap { display:grid; grid-template-columns:1fr; gap:12px; }
.as-filters { display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
.as-filters select, .as-filters input { height:30px; }
.as-tbl { width:100%; border-collapse:collapse; font-size:13px; }
.as-tbl th { text-align:left; color:var(--fg-dim,#9aa4b2); font-weight:600; padding:6px 8px; border-bottom:1px solid var(--border-soft,#2a2f3a); }
.as-tbl td { padding:6px 8px; border-bottom:1px solid var(--border-soft,#222); }
.as-tbl tr { cursor:pointer; }
.as-tbl tr:hover td { background:var(--panel-alt,#1b2029); }
.as-tbl tr.sel td { background:var(--panel-alt,#1b2029); }
.as-ico { font-size:15px; margin-right:4px; }
.as-conf { font-weight:700; text-transform:uppercase; font-size:10.5px; }
.as-panel { position:fixed; top:0; right:0; width:420px; max-width:92vw; height:100vh; overflow:auto;
  background:var(--panel,#161a22); border-left:1px solid var(--border-soft,#2a2f3a); box-shadow:-8px 0 24px rgba(0,0,0,.35);
  padding:16px; z-index:50; transform:translateX(100%); transition:transform .18s ease; }
.as-panel.open { transform:translateX(0); }
.as-panel h2 { margin-top:0; font-size:15px; word-break:break-all; }
.as-panel pre { background:var(--panel-alt,#11151c); padding:10px; border-radius:8px; font-size:11.5px; overflow:auto; }
.as-panel .close { float:right; cursor:pointer; color:var(--fg-dim); font-size:18px; }
.as-tree { background:var(--panel-alt,#11151c); border-radius:8px; padding:6px; margin:8px 0; }
.as-chip { display:inline-block; background:var(--panel-alt,#1b2029); border:1px solid var(--border-soft,#2a2f3a);
  border-radius:6px; padding:1px 6px; font-size:11px; margin:2px 3px 2px 0; }
.as-stats { display:flex; gap:6px; flex-wrap:wrap; margin-bottom:8px; }
`;

function injectCSS() {
  if (document.getElementById("as-style")) return;
  document.head.append(el("style", { id: "as-style", text: CSS }));
}

let filters = { kind: "", source: "", q: "" };

export async function renderAssets(view) {
  injectCSS();
  view.append(el("div", { class: "page-head" }, [
    el("h1", { text: "Assets" }),
    el("div", { class: "btn-row" }, [
      el("button", { class: "btn btn-primary btn-sm", text: "Sweep now",
        onclick: (e) => sweep(e.target) }),
    ]),
  ]));

  const kindSel = el("select", {}, [el("option", { value: "", text: "all kinds" }),
    ...KINDS.map((k) => el("option", { value: k, text: k }))]);
  const srcSel = el("select", {}, [el("option", { value: "", text: "all sources" }),
    ...SOURCES.map((s) => el("option", { value: s, text: s }))]);
  const qI = el("input", { type: "text", placeholder: "search value / notes…" });
  kindSel.addEventListener("change", () => { filters.kind = kindSel.value; load(); });
  srcSel.addEventListener("change", () => { filters.source = srcSel.value; load(); });
  qI.addEventListener("input", () => { filters.q = qI.value.trim(); clearTimeout(qI._t); qI._t = setTimeout(load, 220); });

  view.append(el("div", { class: "panel" }, [
    el("div", { id: "as-stats", class: "as-stats" }),
    el("div", { class: "as-filters", style: "margin-bottom:10px" }, [kindSel, srcSel, qI]),
    el("div", { id: "as-host" }, el("div", { class: "empty", text: "loading…" })),
  ]));

  // side panel (one, reused)
  const panel = el("div", { id: "as-panel", class: "as-panel" });
  view.append(panel);

  await Promise.all([load(), loadStats()]);
}

async function loadStats() {
  const host = document.getElementById("as-stats");
  if (!host) return;
  clear(host);
  try {
    const s = await apiGet("/api/assets/stats");
    host.append(el("span", { class: "tag", text: `${s.total} total` }));
    for (const [k, v] of Object.entries(s.by_kind || {}))
      host.append(el("span", { class: "tag", text: `${k}: ${v}` }));
  } catch (_) { /* ignore */ }
}

async function load() {
  const host = document.getElementById("as-host");
  if (!host) return;
  clear(host);
  const qs = new URLSearchParams();
  if (filters.kind) qs.set("kind", filters.kind);
  if (filters.source) qs.set("source", filters.source);
  if (filters.q) qs.set("q", filters.q);
  let items = [];
  try {
    items = await apiGet("/api/assets" + (qs.toString() ? "?" + qs : ""));
  } catch (e) {
    host.append(el("div", {
      class: "notice " + (isModuleMissing(e) ? "notice-warn" : "notice-err"),
      text: isModuleMissing(e) ? "assets module not loaded yet" : "failed to load: " + e.message,
    }));
    return;
  }
  if (!items.length) { host.append(el("div", { class: "empty", text: "no assets, try Sweep now" })); return; }

  const rows = items.map((a) => {
    const tr = el("tr", {}, [
      el("td", {}, [el("span", { class: "as-ico", text: KIND_ICON[a.kind] || "•" }),
        el("span", { class: "small", text: a.kind })]),
      el("td", { class: "mono", text: a.value }),
      el("td", {}, el("span", { class: "tag", text: a.source })),
      el("td", {}, el("span", { class: "as-conf", style: `color:${CONF_COLOR[a.confidence] || ""}`, text: a.confidence })),
      el("td", { class: "small dim", text: fmtTime(a.last_seen_at) }),
      el("td", {}, (a.tags || []).map((t) => el("span", { class: "as-chip", text: t }))),
    ]);
    tr.addEventListener("click", () => openPanel(a.id, tr));
    return tr;
  });

  host.append(el("table", { class: "as-tbl" }, [
    el("thead", {}, el("tr", {}, ["kind", "value", "source", "conf", "last seen", "tags"].map((h) => el("th", { text: h })))),
    el("tbody", {}, rows),
  ]));
}

async function sweep(btn) {
  if (btn) btn.disabled = true;
  try {
    const r = await apiPost("/api/assets/import");
    const s = r.summary || {};
    toast(`Swept: ${s.findings || 0} findings, ${s.pages || 0} pages, ${s.subdomains || 0} subdomains`, "ok");
    await Promise.all([load(), loadStats()]);
  } catch (e) {
    toast("Sweep failed: " + e.message, "err");
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function openPanel(id, tr) {
  const panel = document.getElementById("as-panel");
  if (!panel) return;
  document.querySelectorAll(".as-tbl tr.sel").forEach((x) => x.classList.remove("sel"));
  if (tr) tr.classList.add("sel");
  clear(panel);
  panel.classList.add("open");
  let a, graph;
  try {
    [a, graph] = await Promise.all([
      apiGet(`/api/assets/${encodeURIComponent(id)}`),
      apiGet(`/api/assets/graph?root=${encodeURIComponent(id)}`).catch(() => null),
    ]);
  } catch (e) { panel.append(el("div", { class: "notice notice-err", text: e.message })); return; }

  panel.append(el("span", { class: "close", text: "✕", onclick: () => panel.classList.remove("open") }));
  panel.append(el("h2", {}, [el("span", { class: "as-ico", text: KIND_ICON[a.kind] || "•" }), a.value]));
  panel.append(el("div", { class: "small dim", text: `${a.kind} · ${a.source} · ${a.confidence}` }));

  // editable tags / notes / confidence
  const tagsI = el("input", { type: "text", value: (a.tags || []).join(", "), placeholder: "tags, comma separated", style: "width:100%" });
  const notesI = el("textarea", { class: "mono", rows: "3", placeholder: "notes…", style: "width:100%", value: a.notes || "" });
  const confSel = el("select", {}, ["low", "medium", "high"].map((c) =>
    el("option", { value: c, text: c, selected: c === a.confidence ? "selected" : null })));
  const saveBtn = el("button", { class: "btn btn-primary btn-sm", text: "Save", onclick: () => save() });
  panel.append(el("div", { style: "margin:10px 0" }, [
    el("label", { class: "fld" }, [el("span", { text: "tags" }), tagsI]),
    el("label", { class: "fld" }, [el("span", { text: "confidence" }), confSel]),
    el("label", { class: "fld" }, [el("span", { text: "notes" }), notesI]),
    el("div", { class: "btn-row", style: "margin-top:6px" }, [saveBtn]),
  ]));

  async function save() {
    saveBtn.disabled = true;
    try {
      await apiPatch(`/api/assets/${encodeURIComponent(id)}`, {
        tags: tagsI.value.split(",").map((t) => t.trim()).filter(Boolean),
        notes: notesI.value, confidence: confSel.value,
      });
      toast("Asset updated", "ok");
      await load();
    } catch (e) { toast("Save failed: " + e.message, "err"); }
    finally { saveBtn.disabled = false; }
  }

  // graph tree (simple SVG)
  if (graph && graph.nodes && graph.nodes.length) {
    panel.append(el("h3", { text: "Relationship tree", style: "margin:12px 0 4px" }));
    panel.append(el("div", { class: "as-tree" }, svgTree(graph, id)));
  }

  // metadata JSON
  panel.append(el("h3", { text: "Metadata", style: "margin:12px 0 4px" }));
  panel.append(el("pre", { text: JSON.stringify(a.metadata || {}, null, 2) }));
  panel.append(el("div", { class: "small dim", style: "margin-top:8px",
    text: `id ${a.id} · discovered ${fmtTime(a.discovered_at)}` }));
}

/* Build a tiny indented SVG tree from the nodes/edges graph. */
function svgTree(graph, rootId) {
  const byId = {}; graph.nodes.forEach((n) => (byId[n.id] = n));
  const children = {}; graph.edges.forEach((e) => (children[e.from] = children[e.from] || []).push(e.to));
  const lines = [];
  const rowH = 22;
  function walk(id, depth) {
    const n = byId[id]; if (!n) return;
    lines.push({ depth, label: `${KIND_ICON[n.kind] || "•"} ${n.value}`, root: id === rootId });
    (children[id] || []).forEach((c) => walk(c, depth + 1));
  }
  // find a top: the root itself, walking its subtree (graph is rooted here)
  walk(rootId, 0);
  const w = 380, h = Math.max(rowH, lines.length * rowH + 6);
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
  svg.setAttribute("width", "100%"); svg.setAttribute("height", h);
  lines.forEach((ln, i) => {
    const x = 8 + ln.depth * 16, y = 14 + i * rowH;
    if (ln.depth > 0) {
      const path = document.createElementNS(svg.namespaceURI, "path");
      path.setAttribute("d", `M${x - 8},${y - rowH / 2} V${y - 4} H${x - 2}`);
      path.setAttribute("stroke", "#4a5568"); path.setAttribute("fill", "none");
      svg.append(path);
    }
    const t = document.createElementNS(svg.namespaceURI, "text");
    t.setAttribute("x", x); t.setAttribute("y", y);
    t.setAttribute("font-size", "12"); t.setAttribute("font-family", "var(--mono,monospace)");
    t.setAttribute("fill", ln.root ? "var(--green,#36c17a)" : "#c7d0db");
    t.textContent = ln.label.length > 46 ? ln.label.slice(0, 44) + "…" : ln.label;
    svg.append(t);
  });
  return svg;
}
