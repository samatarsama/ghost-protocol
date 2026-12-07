/* Notifications tab, reverse-chronological list, unread first, level-colored.
   Click an item to mark it read; "Mark all read" clears the badge. Subscribes
   to the SSE stream while the tab is visible for live updates.
   GET /api/notifications · /stream (SSE) · POST /mark_read · DELETE */

import { apiGet, apiPost, api, el, clear, toast, esc, fmtTime, isModuleMissing } from "/app.js";

const LEVEL = {
  info:     { color: "var(--sev-info,#5b9bd5)",  icon: "ℹ" },
  success:  { color: "var(--green,#36c17a)",     icon: "✔" },
  warn:     { color: "var(--amber,#e0a73a)",     icon: "⚠" },
  critical: { color: "var(--red,#e5484d)",       icon: "❗" },
};

const CSS = `
.nt-list { display:flex; flex-direction:column; gap:6px; }
.nt-item { display:flex; gap:10px; align-items:flex-start; border:1px solid var(--border-soft,#2a2f3a);
  border-left-width:4px; border-radius:8px; padding:9px 11px; background:var(--panel,#161a22); cursor:pointer; }
.nt-item.read { opacity:.55; }
.nt-item:hover { background:var(--panel-alt,#1b2029); }
.nt-icon { font-size:15px; line-height:1.4; }
.nt-body { flex:1; min-width:0; }
.nt-title { font-weight:600; font-size:13.5px; }
.nt-text { color:var(--fg-dim,#9aa4b2); font-size:12.5px; word-break:break-word; }
.nt-meta { display:flex; gap:8px; margin-top:3px; font-size:11px; color:var(--fg-dim,#9aa4b2); }
.nt-dot { width:8px; height:8px; border-radius:50%; margin-top:5px; flex-shrink:0; }
.nt-live { font-size:11px; color:var(--green,#36c17a); }
`;

function injectCSS() {
  if (document.getElementById("nt-style")) return;
  document.head.append(el("style", { id: "nt-style", text: CSS }));
}

let _es = null;  // EventSource

export function renderNotifications(view) {
  injectCSS();
  const liveFlag = el("span", { class: "nt-live", text: "" });
  view.append(el("div", { class: "page-head" }, [
    el("h1", { text: "Notifications" }),
    el("div", { class: "btn-row" }, [
      liveFlag,
      el("button", { class: "btn btn-sm", text: "Mark all read", onclick: () => markAll() }),
      el("button", { class: "btn btn-sm", text: "Clear all", onclick: () => clearAll() }),
    ]),
  ]));

  view.append(el("div", { class: "panel" }, [
    el("div", { id: "nt-host", class: "nt-list" }, el("div", { class: "empty", text: "loading…" })),
  ]));

  load();
  subscribe(liveFlag);

  // teardown returned to the router: close the SSE connection on tab change.
  return () => { if (_es) { try { _es.close(); } catch {} _es = null; } };
}

async function load() {
  const host = document.getElementById("nt-host");
  if (!host) return;
  clear(host);
  let data;
  try {
    data = await apiGet("/api/notifications?limit=200");
  } catch (e) {
    host.append(el("div", {
      class: "notice " + (isModuleMissing(e) ? "notice-warn" : "notice-err"),
      text: isModuleMissing(e) ? "notifications module not loaded yet" : "failed to load: " + e.message,
    }));
    return;
  }
  const items = (data.notifications || []).slice();
  // unread first, then newest first (list already newest-first from API)
  items.sort((a, b) => (Number(a.read) - Number(b.read)) || (b.at > a.at ? 1 : -1));
  if (!items.length) { host.append(el("div", { class: "empty", text: "no notifications" })); return; }
  for (const n of items) host.append(row(n));
}

function row(n) {
  const lvl = LEVEL[n.level] || LEVEL.info;
  const item = el("div", { class: "nt-item" + (n.read ? " read" : ""), style: `border-left-color:${lvl.color}`,
    dataset: { id: n.id } }, [
    el("span", { class: "nt-icon", style: `color:${lvl.color}`, text: lvl.icon }),
    el("div", { class: "nt-body" }, [
      el("div", { class: "nt-title", text: n.title || "(untitled)" }),
      n.body ? el("div", { class: "nt-text", text: n.body }) : null,
      el("div", { class: "nt-meta" }, [
        el("span", { text: n.source || "system" }),
        n.ref ? el("span", { text: `${n.ref.kind}:${n.ref.id}` }) : null,
        el("span", { text: fmtTime(n.at) }),
      ]),
    ]),
    n.read ? null : el("span", { class: "nt-dot", style: `background:${lvl.color}` }),
  ]);
  item.addEventListener("click", () => { if (!n.read) markRead([n.id]); });
  return item;
}

async function markRead(ids) {
  try {
    await apiPost("/api/notifications/mark_read", { ids });
    await load();
  } catch (e) { toast("Failed: " + e.message, "err"); }
}

async function markAll() {
  try {
    await apiPost("/api/notifications/mark_read", { all: true });
    toast("All marked read", "ok");
    await load();
  } catch (e) { toast("Failed: " + e.message, "err"); }
}

async function clearAll() {
  if (!confirm("Clear ALL notifications? This cannot be undone.")) return;
  try {
    await api("/api/notifications?confirm=yes", { method: "DELETE" });
    toast("Notifications cleared", "ok");
    await load();
  } catch (e) { toast("Failed: " + e.message, "err"); }
}

function subscribe(liveFlag) {
  if (_es) { try { _es.close(); } catch {} }
  try {
    _es = new EventSource("/api/notifications/stream");
    _es.onopen = () => { if (liveFlag) liveFlag.textContent = "● live"; };
    _es.onmessage = (ev) => {
      // a new event arrived, cheapest correct refresh is to reload the list
      if (!ev.data) return;
      load();
    };
    _es.onerror = () => { if (liveFlag) liveFlag.textContent = ""; };
  } catch (_) { /* EventSource unavailable; list still works via load() */ }
}
