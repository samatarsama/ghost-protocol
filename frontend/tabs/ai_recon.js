/* AI Recon tab, analytics overview of the crawled index.
   Data: GET /api/search/hosts  +  GET /api/search/overview?host=X
   Modes: "Live" (API) and "Eksempeldata" (built-in sample numbers).
   Auto-refreshes every 30s while the browser tab is visible; the returned
   cleanup function stops the timer on tab switch. */

import { apiGet, el, clear, isModuleMissing } from "/app.js";

const REFRESH_MS = 30000;
const STYLE_ID = "ai-recon-style";

/* Numbers from the design mock, shown in Eksempeldata mode. */
export const SAMPLE_OVERVIEW = {
  host: "eksempel.no",
  indexed_pages: 12482,
  analyzed_pages: 12482,
  relevant_observations: 87,
  manual_review_pending: 6,
  categorization: {
    api_docs: 24,
    technical_docs: 18,
    application_overview: 15,
    changed_content: 12,
    other_observations: 18,
  },
  analysis_queue: [
    { stage: "url_discovery", status: "completed" },
    { stage: "content_indexing", status: "completed" },
    { stage: "ai_classification", status: "completed" },
    { stage: "evidence_validation", status: "pending_review" },
  ],
};

const TILES = [
  ["indexed_pages", "Indekserte sider"],
  ["analyzed_pages", "Analyserte sider"],
  ["relevant_observations", "Relevante observasjoner"],
  ["manual_review_pending", "Manuell gjennomgang"],
];

/* Fixed order + labels from the mock; unknown keys are appended, humanized. */
const CATEGORY_LABELS = {
  api_docs: "API-dokumentasjon",
  technical_docs: "Tekniske dokumenter",
  application_overview: "Applikasjonsoversikt",
  changed_content: "Endret innhold",
  other_observations: "Andre observasjoner",
};

const STAGE_LABELS = {
  url_discovery: "URL discovery",
  content_indexing: "Content indexing",
  ai_classification: "AI classification",
  evidence_validation: "Evidence validation",
};

/* icon + label always travel together, status is never colour alone. */
const STATUS = {
  completed:      { icon: "✅",       cls: "ok",   label: "Completed" },
  pending_review: { icon: "ⓘ",       cls: "info", label: "Pending review" },
  in_progress:    { icon: "⚠️", cls: "warn", label: "In progress" },
  failed:         { icon: "❌",       cls: "bad",  label: "Failed" },
};
const STATUS_ALIASES = {
  complete: "completed", done: "completed", finished: "completed", ok: "completed",
  pending: "pending_review", review: "pending_review", needs_review: "pending_review",
  running: "in_progress", queued: "in_progress", started: "in_progress",
  error: "failed", errored: "failed",
};

const CSS = `
.air-head { display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; margin:0 0 14px; }
.air-head h1 { font-size:18px; margin:0; font-weight:600; display:flex; align-items:center; gap:8px; }
.air-tools { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
.air-tools select { width:auto; min-width:190px; padding:5px 8px; font-size:12.5px; }
.air-seg { display:inline-flex; border:1px solid var(--border); border-radius:var(--radius-sm); overflow:hidden; }
.air-seg button { background:var(--panel-alt); color:var(--fg-dim); border:0; padding:5px 11px; font:inherit; font-size:12px; font-weight:500; cursor:pointer; }
.air-seg button + button { border-left:1px solid var(--border); }
.air-seg button[aria-pressed="true"] { background:var(--accent-dim); color:var(--fg); }
.air-card { background:var(--panel); border:1px solid var(--border); border-radius:var(--radius); overflow:hidden; }
.air-sec { padding:16px 18px; }
.air-sec + .air-sec { border-top:1px solid var(--border); }
.air-sec h2 { margin:0 0 12px; font-size:13.5px; font-weight:600; letter-spacing:.2px; }
.air-tiles { display:grid; grid-template-columns:repeat(2, 1fr); gap:20px 28px; }
.air-tile .cap { color:var(--fg-muted); font-size:11.5px; text-transform:uppercase; letter-spacing:.4px; }
.air-tile .num { font-size:30px; font-weight:650; line-height:1.15; font-family:var(--mono); font-variant-numeric:tabular-nums; color:var(--fg); }
.air-bars { display:grid; grid-template-columns:minmax(120px, max-content) 1fr; gap:9px 14px; align-items:center; }
.air-bars .lbl { color:var(--fg-dim); font-size:12.5px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.air-bars .track { display:flex; align-items:center; gap:9px; min-width:0; padding:2px 0; border-radius:4px; }
.air-bars .track:hover .bar { filter:brightness(1.2); }
.air-bars .bar { height:14px; min-width:2px; background:var(--accent); border-radius:0 4px 4px 0; transition:width .35s ease; }
.air-bars .val { font-family:var(--mono); font-size:12.5px; color:var(--fg); font-variant-numeric:tabular-nums; flex-shrink:0; }
.air-queue { list-style:none; margin:0; padding:0; display:flex; flex-direction:column; gap:9px; }
.air-queue li { display:grid; grid-template-columns:22px minmax(150px, 240px) 1fr; align-items:center; gap:8px; font-size:13px; }
.air-queue .ic { text-align:center; font-size:14px; line-height:1; }
.air-queue .ic.ok { color:var(--green); } .air-queue .ic.info { color:var(--accent); font-size:16px; font-weight:700; }
.air-queue .ic.warn { color:var(--amber); } .air-queue .ic.bad { color:var(--red); }
.air-queue .st { color:var(--fg-dim); }
.air-queue .st.info { color:var(--accent); } .air-queue .st.warn { color:var(--amber); } .air-queue .st.bad { color:var(--red); }
.air-foot { display:flex; justify-content:space-between; gap:10px; margin-top:8px; color:var(--fg-muted); font-size:11.5px; }
.air-note { margin-bottom:12px; }
@media (max-width: 560px) { .air-tiles { grid-template-columns:1fr; } .air-queue li { grid-template-columns:22px 1fr auto; } }
@media (prefers-reduced-motion: reduce) { .air-bars .bar { transition:none; } }
`;

/* ----------------------------------------------------------- pure helpers */

/** 12482 → "12 482" (Norwegian grouping, non-breaking thin-safe space). */
export function fmtNum(n) {
  const v = Number(n);
  if (n == null || n === "" || !Number.isFinite(v)) return "-";
  return Math.round(v).toString().replace(/\B(?=(\d{3})+(?!\d))/g, " ");
}

function humanize(key) {
  const s = String(key || "").replace(/[_-]+/g, " ").trim();
  return s ? s[0].toUpperCase() + s.slice(1) : "-";
}

/** Categorization object → ordered rows with widths; biggest value = 100 %. */
export function barRows(categorization) {
  const src = categorization && typeof categorization === "object" ? categorization : {};
  const keys = [
    ...Object.keys(CATEGORY_LABELS).filter((k) => k in src),
    ...Object.keys(src).filter((k) => !(k in CATEGORY_LABELS)),
  ];
  const rows = keys.map((k) => ({
    key: k,
    label: CATEGORY_LABELS[k] || humanize(k),
    value: Math.max(0, Number(src[k]) || 0),
  }));
  const max = Math.max(0, ...rows.map((r) => r.value));
  for (const r of rows) r.pct = max > 0 ? Math.round((r.value / max) * 1000) / 10 : 0;
  return rows;
}

export function statusInfo(status) {
  const raw = String(status || "").toLowerCase().trim().replace(/[\s-]+/g, "_");
  const key = STATUS[raw] ? raw : STATUS_ALIASES[raw];
  if (key) return { key, ...STATUS[key] };
  return { key: raw || "unknown", icon: "•", cls: "", label: raw ? humanize(raw) : "Unknown" };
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

/* ------------------------------------------------------------- rendering */

function ensureStyle() {
  if (document.getElementById(STYLE_ID)) return;
  const s = document.createElement("style");
  s.id = STYLE_ID;
  s.textContent = CSS;
  document.head.append(s);
}

function renderOverview(host, ov) {
  clear(host);
  const tiles = el("div", { class: "air-tiles" }, TILES.map(([key, cap]) =>
    el("div", { class: "air-tile" }, [
      el("div", { class: "cap", text: cap }),
      el("div", { class: "num", text: fmtNum(ov?.[key]) }),
    ])));

  const rows = barRows(ov?.categorization);
  const bars = rows.length
    ? el("div", { class: "air-bars", role: "list" }, rows.flatMap((r) => [
        el("div", { class: "lbl", text: r.label, title: r.label }),
        el("div", { class: "track", role: "listitem", title: `${r.label}: ${fmtNum(r.value)}`,
                    "aria-label": `${r.label}: ${fmtNum(r.value)}` }, [
          el("div", { class: "bar", style: `width:calc((100% - 56px) * ${r.pct / 100})` }),
          el("span", { class: "val", text: fmtNum(r.value) }),
        ]),
      ]))
    : el("div", { class: "empty", text: "Ingen kategoriserte observasjoner ennå." });

  const queue = Array.isArray(ov?.analysis_queue) ? ov.analysis_queue : [];
  const list = queue.length
    ? el("ul", { class: "air-queue" }, queue.map((q) => {
        const st = statusInfo(q.status);
        return el("li", {}, [
          el("span", { class: `ic ${st.cls}`, "aria-hidden": "true", text: st.icon }),
          el("span", { text: STAGE_LABELS[q.stage] || humanize(q.stage) }),
          el("span", { class: `st ${st.cls}`, text: st.label }),
        ]);
      }))
    : el("div", { class: "empty", text: "Analysekøen er tom." });

  host.append(el("div", { class: "air-card" }, [
    el("div", { class: "air-sec" }, tiles),
    el("div", { class: "air-sec" }, [el("h2", { text: "Kategorisering" }), bars]),
    el("div", { class: "air-sec" }, [el("h2", { text: "Analysis queue" }), list]),
  ]));
}

/* ------------------------------------------------------------------- tab */

export async function renderAiRecon(view) {
  ensureStyle();

  let mode = "live";          // "live" | "sample"
  let hosts = [];
  let selected = "";
  let seq = 0;                // drops responses from superseded requests
  let alive = true;

  const hostSel = el("select", { "aria-label": "Vert", onchange: () => { selected = hostSel.value; load(); } });
  const liveBtn = el("button", { type: "button", text: "Live", onclick: () => setMode("live") });
  const sampleBtn = el("button", { type: "button", text: "Eksempeldata", onclick: () => setMode("sample") });
  const refreshBtn = el("button", { class: "btn btn-sm", type: "button", title: "Oppdater nå",
    text: "↻ Oppdater", onclick: () => load() });
  const note = el("div", { class: "air-note" });
  const body = el("div", {}, el("div", { class: "empty", text: "Laster…" }));
  const updated = el("span", { text: "" });
  const source = el("span", { text: "" });

  view.append(
    el("div", { class: "air-head" }, [
      el("h1", {}, [el("span", { "aria-hidden": "true", text: "🧠" }), "AI Recon Analysis"]),
      el("div", { class: "air-tools" }, [
        hostSel,
        el("div", { class: "air-seg", role: "group", "aria-label": "Datakilde" }, [sampleBtn, liveBtn]),
        refreshBtn,
      ]),
    ]),
    note, body,
    el("div", { class: "air-foot" }, [source, updated]),
  );

  function setNote(kind, text) {
    clear(note);
    if (text) note.append(el("div", { class: `notice notice-${kind}`, text }));
  }

  function paintMode() {
    liveBtn.setAttribute("aria-pressed", String(mode === "live"));
    sampleBtn.setAttribute("aria-pressed", String(mode === "sample"));
    hostSel.disabled = mode === "sample" || !hosts.length;
  }

  function paintHosts() {
    clear(hostSel);
    if (!hosts.length) {
      hostSel.append(el("option", { value: "", text: "Ingen verter i indeksen" }));
      return;
    }
    for (const h of hosts) {
      hostSel.append(el("option", { value: h.host,
        text: h.pages != null ? `${h.host} (${fmtNum(h.pages)})` : h.host }));
    }
    if (!hosts.some((h) => h.host === selected)) selected = hosts[0].host;
    hostSel.value = selected;
  }

  function showSample(kind, text) {
    setNote(kind, text);
    renderOverview(body, SAMPLE_OVERVIEW);
    source.textContent = "Kilde: eksempeldata";
    updated.textContent = "";
  }

  function setMode(m) {
    if (mode === m) return;
    mode = m;
    load();
  }

  async function load() {
    const my = ++seq;
    paintMode();
    if (mode === "sample") {
      showSample("info", "Viser eksempeldata. Bytt til Live for å se tall fra indeksen.");
      return;
    }
    refreshBtn.disabled = true;
    try {
      let list;
      try {
        list = normalizeHosts(await apiGet("/api/search/hosts"));
      } catch (e) {
        if (!alive || my !== seq) return;
        hosts = []; paintHosts(); paintMode();
        showSample(isModuleMissing(e) ? "warn" : "err", isModuleMissing(e)
          ? "Search module not loaded yet, viser eksempeldata."
          : `Kunne ikke hente verter (${e.message}), viser eksempeldata.`);
        return;
      }
      if (!alive || my !== seq) return;
      hosts = list; paintHosts(); paintMode();
      if (!hosts.length) {
        showSample("info", "Indeksen er tom, viser eksempeldata. Start en crawl fra Search-fanen for å få live-tall.");
        return;
      }
      try {
        const ov = await apiGet(`/api/search/overview?host=${encodeURIComponent(selected)}`);
        if (!alive || my !== seq) return;
        setNote("", "");
        renderOverview(body, ov && typeof ov === "object" ? ov : {});
        source.textContent = `Kilde: live · ${ov?.host || selected}`;
        updated.textContent = "Oppdatert " + new Date().toLocaleTimeString("nb-NO");
      } catch (e) {
        if (!alive || my !== seq) return;
        showSample(isModuleMissing(e) ? "warn" : "err", isModuleMissing(e)
          ? "Search module not loaded yet, viser eksempeldata."
          : `Kunne ikke hente oversikt for ${selected} (${e.message}), viser eksempeldata.`);
      }
    } finally {
      if (alive && my === seq) refreshBtn.disabled = false;
    }
  }

  const tick = () => { if (alive && mode === "live" && !document.hidden) load(); };
  const onVisible = () => { if (!document.hidden) tick(); };
  const timer = setInterval(tick, REFRESH_MS);
  document.addEventListener("visibilitychange", onVisible);

  await load();

  return () => {
    alive = false;
    clearInterval(timer);
    document.removeEventListener("visibilitychange", onVisible);
  };
}
