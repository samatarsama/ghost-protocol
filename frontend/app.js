/* ===========================================================================
   app.js, router, shared API client, top bar / health, toasts, markdown.
   Vanilla ES modules, no build step.
   =========================================================================== */

import { renderDashboard } from "/tabs/dashboard.js";
import { renderScope }     from "/tabs/scope.js";
import { renderRecon }     from "/tabs/recon.js";
import { renderScanners }  from "/tabs/scanners.js";
import { renderReports }   from "/tabs/reports.js";
import { renderChat }      from "/tabs/chat.js";
import { renderOwasp }     from "/tabs/owasp.js";
import { renderVersions }  from "/tabs/versions.js";
import { renderModules }   from "/tabs/modules.js";
import { renderDorks }     from "/tabs/dorks.js";
import { renderSearch }    from "/tabs/search.js";
import { renderAiRecon }   from "/tabs/ai_recon.js";
import { renderTraffic }   from "/tabs/traffic.js";
import { renderCommands }  from "/tabs/commands.js";
import { renderLlmRecords } from "/tabs/llm_records.js";
import { renderEngagements } from "/tabs/engagements.js";
import { renderWorkspaces }  from "/tabs/workspaces.js";
import { renderAssets }      from "/tabs/assets.js";
import { renderNotifications } from "/tabs/notifications.js";
import { renderSkills }      from "/tabs/skills.js";
import { renderSettings }    from "/tabs/settings.js";
import { renderRepeater }    from "/tabs/repeater.js";
import { renderAiRunner }    from "/tabs/ai_runner.js";   // AI Engagement Runner

/* ---------------------------------------------------------------- API client */

export const API_BASE = ""; // same origin, backend serves this app at /

/** Low-level JSON fetch. Throws {status, body, notFound} on non-2xx. */
export async function api(path, opts = {}) {
  const url = API_BASE + path;
  const headers = { ...(opts.headers || {}) };
  let body = opts.body;
  if (body && typeof body === "object" && !(body instanceof FormData)) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(url, { ...opts, headers, body });
  } catch (e) {
    const err = new Error("network error: " + e.message);
    err.network = true;
    throw err;
  }
  const ct = res.headers.get("content-type") || "";
  const data = ct.includes("application/json") ? await res.json().catch(() => null)
                                                : await res.text();
  if (!res.ok) {
    const err = new Error(`HTTP ${res.status}`);
    err.status = res.status;
    err.notFound = res.status === 404;
    err.body = data;
    throw err;
  }
  return data;
}

export const apiGet   = (p)      => api(p);
export const apiPost  = (p, b)   => api(p, { method: "POST", body: b });
export const apiPatch = (p, b)   => api(p, { method: "PATCH", body: b });

/** True when an error means "endpoint owned by another agent isn't wired yet". */
export function isModuleMissing(err) {
  return !!(err && (err.notFound || err.network));
}

/* ------------------------------------------------------------ shared state */

export const state = {
  health: null,
  scope: null,          // currently loaded scope object (or null)
  scopeLoaded: false,
  latestRecon: null,    // last recon result set, for chat context
  marked: [],           // marked findings cache
};

/* -------------------------------------------------------------------- toast */

export function toast(msg, kind = "info", ms = 3200) {
  const host = document.getElementById("toast-host");
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = msg;
  host.appendChild(el);
  setTimeout(() => { el.style.opacity = "0"; el.style.transition = "opacity .25s"; }, ms - 250);
  setTimeout(() => el.remove(), ms);
}

/* ------------------------------------------------------- tiny DOM helpers */

export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "html") node.innerHTML = v;
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
    else if (k === "dataset") Object.assign(node.dataset, v);
    else node.setAttribute(k, v);
  }
  for (const c of [].concat(children)) {
    if (c == null) continue;
    node.append(c.nodeType ? c : document.createTextNode(c));
  }
  return node;
}
export function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); return node; }

/** Escape text for safe insertion into HTML. */
export function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

/* ---------------------------------------------- tiny inline markdown parser */
/* Supports: headings, bold, italic, inline code, fenced code blocks, links,
   unordered/ordered lists, paragraphs. Returns an HTML string. ~50 lines. */
export function markdown(src) {
  const esc2 = esc;
  const lines = String(src ?? "").replace(/\r\n/g, "\n").split("\n");
  const out = [];
  let i = 0, list = null;
  const inline = (t) => esc2(t)
    .replace(/`([^`]+)`/g, (_, c) => `<code>${c}</code>`)
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/(^|[^*])\*([^*]+)\*/g, "$1<em>$2</em>")
    .replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g,
      '<a href="$2" target="_blank" rel="noopener">$1</a>');
  const closeList = () => { if (list) { out.push(`</${list}>`); list = null; } };
  while (i < lines.length) {
    const line = lines[i];
    const fence = line.match(/^```(\w+)?\s*$/);
    if (fence) {                                    // fenced code block
      closeList();
      const buf = []; i++;
      while (i < lines.length && !/^```\s*$/.test(lines[i])) buf.push(lines[i++]);
      i++;
      out.push(`<pre class="code">${esc2(buf.join("\n"))}</pre>`);
      continue;
    }
    const h = line.match(/^(#{1,4})\s+(.*)$/);
    if (h) { closeList(); out.push(`<h${h[1].length} class="md-h">${inline(h[2])}</h${h[1].length}>`); i++; continue; }
    const ul = line.match(/^\s*[-*]\s+(.*)$/);
    const ol = line.match(/^\s*\d+\.\s+(.*)$/);
    if (ul || ol) {
      const want = ul ? "ul" : "ol";
      if (list !== want) { closeList(); out.push(`<${want}>`); list = want; }
      out.push(`<li>${inline((ul || ol)[1])}</li>`);
      i++; continue;
    }
    if (line.trim() === "") { closeList(); i++; continue; }
    closeList();
    out.push(`<p>${inline(line)}</p>`);
    i++;
  }
  closeList();
  return out.join("\n");
}

/* ------------------------------------------------------- domain helpers */

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
export function sevClass(sev) {
  const s = String(sev || "info").toLowerCase();
  return SEVERITIES.includes(s) ? `sev sev-${s}` : "sev sev-info";
}
export function fmtTime(ts) {
  if (!ts) return "-";
  const d = typeof ts === "number" ? new Date(ts * (ts < 1e12 ? 1000 : 1)) : new Date(ts);
  return isNaN(d) ? String(ts) : d.toLocaleString();
}

/** Poll GET /api/jobs/{id} until done/error. onTick(job) called each poll. */
export function pollJob(jobId, onTick, { interval = 1200, timeout = 300000 } = {}) {
  let stopped = false;
  const started = Date.now();
  return new Promise((resolve, reject) => {
    const tick = async () => {
      if (stopped) return;
      try {
        const job = await apiGet(`/api/jobs/${encodeURIComponent(jobId)}`);
        if (onTick) onTick(job);
        const st = (job.status || "").toLowerCase();
        if (st === "done" || st === "complete" || st === "completed" || st === "finished")
          return resolve(job);
        if (st === "error" || st === "failed")
          return reject(Object.assign(new Error(job.error || "job failed"), { job }));
      } catch (e) {
        if (e.notFound) return reject(e);
      }
      if (Date.now() - started > timeout) return reject(new Error("job polling timed out"));
      if (!stopped) setTimeout(tick, interval);
    };
    tick();
  });
}

/** Flag a target/finding for deeper testing → POST /api/reports/mark. */
export async function markFinding({ target, kind, note = "", source = "", severity = "", title = "" }) {
  const res = await apiPost("/api/reports/mark", { target, kind, note, source, severity, title });
  toast(`Marked ${target || kind || "item"} for deeper testing`, "ok");
  return res;
}

/* ----------------------------------------------------------- health / topbar */

export async function refreshHealth() {
  const owner  = document.getElementById("tb-owner");
  const llmPill = document.getElementById("tb-llm");
  const scopePill = document.getElementById("tb-scope");
  try {
    const h = await apiGet("/api/health");
    state.health = h;
    // scope
    const loaded = !!(h.scope_loaded ?? state.scopeLoaded);
    state.scopeLoaded = loaded;
    if (h.scope) state.scope = h.scope;
    const ownerName = h.scope?.owner || h.owner || state.scope?.owner;
    owner.textContent = ownerName || "-";
    // bypass state overrides the pill color -- show red/amber warning when ON
    const bypass = h.bypass || {};
    if (bypass.enabled) {
      setPill(scopePill, "amber", "scope: BYPASS ON");
    } else {
      setPill(scopePill, loaded ? "green" : "red", loaded ? "scope: loaded" : "scope: not loaded");
    }
    renderBypassBanner(bypass);
    // llm
    const llm = h.llm || {};
    const lstat = (llm.status || h.llm_status || "unknown").toLowerCase();
    const label = `llm: ${llm.backend || llm.model || lstat}`;
    const kind = lstat === "ok" || lstat === "ready" || lstat === "up" ? "green"
               : lstat === "degraded" || lstat === "loading" ? "amber"
               : lstat === "unknown" ? "muted" : "red";
    setPill(llmPill, kind, label);
  } catch (e) {
    setPill(llmPill, "red", "llm: offline");
    setPill(scopePill, state.scopeLoaded ? "green" : "red",
            state.scopeLoaded ? "scope: loaded" : "scope: not loaded");
  }
}

let _bypassTick = null;
let _bypassExpiry = 0;

function renderBypassBanner(bypass) {
  const banner = document.getElementById("bypass-banner");
  if (!banner) return;
  if (!bypass || !bypass.enabled) {
    banner.classList.add("hidden");
    document.body.classList.remove("bypass-on");
    if (_bypassTick) { clearInterval(_bypassTick); _bypassTick = null; }
    return;
  }
  banner.classList.remove("hidden");
  document.body.classList.add("bypass-on");
  const reasonEl = document.getElementById("bb-reason");
  if (reasonEl) reasonEl.textContent = bypass.reason ? `(${bypass.reason})` : "";
  // Anchor expiry locally so the countdown ticks without polling /api/health every second.
  _bypassExpiry = Date.now() + (bypass.seconds_remaining || 0) * 1000;
  const paint = () => {
    const remEl = document.getElementById("bb-remaining");
    if (!remEl) return;
    const s = Math.max(0, Math.floor((_bypassExpiry - Date.now()) / 1000));
    const m = Math.floor(s / 60), ss = s % 60;
    remEl.textContent = m + "m " + String(ss).padStart(2, "0") + "s";
    if (s <= 0) { refreshHealth(); }   // server-side auto-expire -> refresh state
  };
  paint();
  if (!_bypassTick) _bypassTick = setInterval(paint, 1000);
  const btn = document.getElementById("bb-reenable");
  if (btn && !btn._wired) {
    btn._wired = true;
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        await apiPost("/api/scope/bypass", { enabled: false });
        refreshHealth();
      } finally {
        btn.disabled = false;
      }
    });
  }
}

function setPill(node, kind, text) {
  node.className = `pill pill-${kind}`;
  node.querySelector(".pill-txt").textContent = text;
}

/* ------------------------------------------------------------------- router */

const ROUTES = {
  dashboard: renderDashboard,
  scope:     renderScope,
  recon:     renderRecon,
  scanners:  renderScanners,
  reports:   renderReports,
  chat:      renderChat,
  owasp:     renderOwasp,
  versions:  renderVersions,
  modules:   renderModules,
  dorks:     renderDorks,
  search:    renderSearch,
  ai_recon:  renderAiRecon,
  traffic:   renderTraffic,
  commands:  renderCommands,
  llm_records: renderLlmRecords,
  engagements: renderEngagements,
  workspaces:  renderWorkspaces,
  assets:      renderAssets,
  notifications: renderNotifications,
  skills:      renderSkills,
  settings:    renderSettings,
  repeater:    renderRepeater,
  ai_runner:   renderAiRunner,   // AI Engagement Runner
};

let _cleanup = null;  // teardown fn returned by current tab (stop polling etc.)

function currentTab() {
  const t = (location.hash || "#dashboard").replace(/^#/, "");
  return ROUTES[t] ? t : "dashboard";
}

async function route() {
  if (typeof _cleanup === "function") { try { _cleanup(); } catch {} _cleanup = null; }
  const tab = currentTab();
  // active nav state
  document.querySelectorAll("#nav-list a").forEach((a) =>
    a.classList.toggle("active", a.dataset.tab === tab));
  const view = document.getElementById("view");
  // subtle swap transition (reduced-motion honored via media query + token zeroing)
  const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  view.classList.add("swapping");
  if (!reduce) await new Promise((r) => setTimeout(r, 120));
  clear(view);
  view.classList.remove("fade-in");
  document.getElementById("main").focus();
  try {
    _cleanup = await ROUTES[tab](view) || null;
  } catch (e) {
    view.append(el("div", { class: "notice notice-err", text: "Failed to render tab: " + (e.message || e) }));
    console.error(e);
  }
  view.classList.remove("swapping");
  void view.offsetWidth;            // restart the fade-in animation
  view.classList.add("fade-in");
}

/* ------------------------------------------------------- theme toggle */

const THEME_KEY = "gp-theme";

function systemPrefersLight() {
  return !!(window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches);
}
/** Effective theme accounting for stored choice, else system preference. */
function effectiveTheme() {
  const stored = localStorage.getItem(THEME_KEY);
  if (stored === "light" || stored === "dark") return stored;
  return systemPrefersLight() ? "light" : "dark";
}
/** Swap logo + sidebar mark art to match the active theme. */
function swapBrandArt(theme) {
  const light = theme === "light";
  const logo = document.getElementById("tb-logo");
  if (logo) logo.src = light
    ? "/assets/logo/ghost-protocol-logo-horizontal-light.svg"
    : "/assets/logo/ghost-protocol-logo-horizontal-dark.svg";
  const mark = document.getElementById("brand-mark-img");
  if (mark) mark.src = light
    ? "/assets/logo/ghost-protocol-mark-light.svg"
    : "/assets/logo/ghost-protocol-mark-dark.svg";
}
/** Apply the current theme choice to <html>, swap art + toggle icon. */
export function applyTheme() {
  const stored = localStorage.getItem(THEME_KEY);
  const root = document.documentElement;
  if (stored === "light" || stored === "dark") root.setAttribute("data-theme", stored);
  else root.removeAttribute("data-theme");   // follow system
  const eff = effectiveTheme();
  swapBrandArt(eff);
  const icon = document.getElementById("theme-toggle-icon");
  if (icon) icon.textContent = eff === "light" ? "☀" : "☽";  // sun / moon
}
function initThemeToggle() {
  const btn = document.getElementById("theme-toggle");
  if (btn) btn.addEventListener("click", () => {
    localStorage.setItem(THEME_KEY, effectiveTheme() === "light" ? "dark" : "light");
    applyTheme();
  });
  if (window.matchMedia) {
    window.matchMedia("(prefers-color-scheme: light)").addEventListener("change", () => {
      if (!localStorage.getItem(THEME_KEY)) applyTheme();   // only when following system
    });
  }
  applyTheme();
}

/* ------------------------------------------------------------------- boot */

window.addEventListener("hashchange", route);
window.addEventListener("DOMContentLoaded", () => {
  if (!location.hash) location.hash = "#dashboard";
  initThemeToggle();
  refreshHealth();
  setInterval(refreshHealth, 15000);  // keep top bar fresh
  route();
});
