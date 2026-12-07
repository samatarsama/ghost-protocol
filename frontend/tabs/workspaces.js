/* Workspaces tab, card grid of engagement workspaces. Create, activate /
   deactivate, soft-delete. The active workspace is shown with a ring + badge;
   a future app.js patch can mirror it in the top bar (see README_platform.md).
   GET/POST/PATCH/DELETE /api/workspaces · POST /{id}/activate · /deactivate */

import { apiGet, apiPost, apiPatch, api, el, clear, toast, esc, fmtTime, isModuleMissing } from "/app.js";

const CSS = `
.ws-grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(260px,1fr)); gap:14px; }
.ws-card { position:relative; border:1px solid var(--border-soft,#2a2f3a); border-radius:12px;
  background:var(--panel,#161a22); padding:14px 14px 12px; overflow:hidden; }
.ws-card.active { border-color:var(--green,#36c17a); box-shadow:0 0 0 1px var(--green,#36c17a) inset; }
.ws-card .swatch { position:absolute; top:0; left:0; width:100%; height:4px; }
.ws-card h3 { margin:6px 0 2px; font-size:15px; display:flex; align-items:center; gap:8px; }
.ws-card .desc { color:var(--fg-dim,#9aa4b2); font-size:12.5px; min-height:16px; margin-bottom:8px; }
.ws-card .counts { display:flex; gap:6px; flex-wrap:wrap; margin:6px 0 10px; }
.ws-card .ws-tags { display:flex; gap:4px; flex-wrap:wrap; margin-bottom:8px; }
.ws-active-badge { font-size:10.5px; font-weight:700; color:var(--green,#36c17a);
  border:1px solid var(--green,#36c17a); border-radius:6px; padding:1px 6px; }
.ws-card .row-actions { display:flex; gap:6px; margin-top:4px; }
.ws-create { display:grid; grid-template-columns:1fr 1fr; gap:8px; }
.ws-create .full { grid-column:1 / -1; }
.ws-color { width:48px; height:34px; padding:2px; border-radius:6px; border:1px solid var(--border-soft,#2a2f3a); background:transparent; }
`;

function injectCSS() {
  if (document.getElementById("ws-style")) return;
  document.head.append(el("style", { id: "ws-style", text: CSS }));
}

export async function renderWorkspaces(view) {
  injectCSS();
  view.append(el("div", { class: "page-head" }, [
    el("h1", { text: "Workspaces" }),
    el("span", { class: "sub", text: "logical isolation per engagement, one active at a time" }),
  ]));

  // ---- create panel ----
  const nameI = el("input", { type: "text", placeholder: "e.g. NRK VDP", style: "width:100%" });
  const descI = el("input", { type: "text", placeholder: "short description", style: "width:100%" });
  const colorI = el("input", { type: "color", class: "ws-color", value: "#4f8cff" });
  const scopeI = el("input", { type: "text", class: "mono", placeholder: "active_scope_ref (optional path)", style: "width:100%" });
  const tagsI = el("input", { type: "text", placeholder: "tags, comma separated", style: "width:100%" });
  const createBtn = el("button", { class: "btn btn-primary btn-sm", text: "Create workspace",
    onclick: () => create() });

  view.append(el("div", { class: "panel" }, [
    el("h2", { text: "Create workspace" }),
    el("div", { class: "ws-create" }, [
      el("label", { class: "fld" }, [el("span", { text: "name" }), nameI]),
      el("label", { class: "fld" }, [el("span", { text: "color" }), colorI]),
      el("label", { class: "fld full" }, [el("span", { text: "description" }), descI]),
      el("label", { class: "fld full" }, [el("span", { text: "scope ref" }), scopeI]),
      el("label", { class: "fld full" }, [el("span", { text: "tags" }), tagsI]),
    ]),
    el("div", { class: "btn-row", style: "margin-top:8px" }, [createBtn]),
  ]));

  view.append(el("div", { class: "panel" }, [
    el("h2", { text: "All workspaces" }),
    el("div", { id: "ws-host" }, el("div", { class: "empty", text: "loading…" })),
  ]));

  async function create() {
    const name = nameI.value.trim();
    if (!name) { toast("Name is required", "err"); return; }
    const tags = tagsI.value.split(",").map((t) => t.trim()).filter(Boolean);
    createBtn.disabled = true;
    try {
      await apiPost("/api/workspaces", {
        name, description: descI.value.trim(), color: colorI.value,
        active_scope_ref: scopeI.value.trim() || null, tags,
      });
      toast("Workspace created", "ok");
      nameI.value = descI.value = scopeI.value = tagsI.value = "";
      await load();
    } catch (e) {
      toast("Create failed: " + e.message, "err");
    } finally {
      createBtn.disabled = false;
    }
  }

  await load();
}

async function load() {
  const host = document.getElementById("ws-host");
  if (!host) return;
  clear(host);
  let items = [];
  let currentId = null;
  try {
    [items, currentId] = await Promise.all([
      apiGet("/api/workspaces"),
      apiGet("/api/workspaces/current").then((w) => (w ? w.id : null)).catch(() => null),
    ]);
  } catch (e) {
    host.append(el("div", {
      class: "notice " + (isModuleMissing(e) ? "notice-warn" : "notice-err"),
      text: isModuleMissing(e) ? "workspaces module not loaded yet" : "failed to load: " + e.message,
    }));
    return;
  }
  if (!items.length) { host.append(el("div", { class: "empty", text: "no workspaces yet" })); return; }

  const grid = el("div", { class: "ws-grid" });
  for (const ws of items) {
    const active = ws.id === currentId;
    const tags = (ws.tags || []).map((t) => el("span", { class: "tag", text: t }));
    const card = el("div", { class: "ws-card" + (active ? " active" : "") }, [
      el("div", { class: "swatch", style: `background:${esc(ws.color || "#4f8cff")}` }),
      el("h3", {}, [
        el("span", { text: ws.name }),
        active ? el("span", { class: "ws-active-badge", text: "ACTIVE" }) : null,
      ]),
      el("div", { class: "desc", text: ws.description || "" }),
      tags.length ? el("div", { class: "ws-tags" }, tags) : null,
      el("div", { class: "counts" }, [
        el("span", { class: "tag", text: `created ${fmtTime(ws.created_at)}` }),
      ]),
      el("div", { class: "row-actions" }, [
        active
          ? el("button", { class: "btn btn-sm", text: "Deactivate", onclick: () => deactivate() })
          : el("button", { class: "btn btn-primary btn-sm", text: "Activate", onclick: () => activate(ws.id) }),
        el("button", { class: "btn btn-sm", text: "Delete", onclick: () => del(ws.id, ws.name) }),
      ]),
    ]);
    // lazily fetch counts for the detail line
    apiGet(`/api/workspaces/${encodeURIComponent(ws.id)}`).then((d) => {
      const c = d.counts || {};
      card.querySelector(".counts").append(
        el("span", { class: "tag", text: `${c.findings ?? 0} findings` }),
        el("span", { class: "tag", text: `${c.assets ?? 0} assets` }),
        el("span", { class: "tag", text: `${c.engagements ?? 0} engagements` }),
      );
    }).catch(() => {});
    grid.append(card);
  }
  host.append(grid);
}

async function activate(id) {
  try {
    const r = await apiPost(`/api/workspaces/${encodeURIComponent(id)}/activate`);
    toast("Workspace activated" + (r.scope_loaded?.owner ? ` · scope ${r.scope_loaded.owner}` : ""), "ok");
    await load();
  } catch (e) { toast("Activate failed: " + e.message, "err"); }
}

async function deactivate() {
  try {
    await apiPost("/api/workspaces/deactivate");
    toast("Workspace deactivated", "ok");
    await load();
  } catch (e) { toast("Deactivate failed: " + e.message, "err"); }
}

async function del(id, name) {
  if (!confirm(`Delete workspace "${name}"? (soft delete, hidden from list)`)) return;
  try {
    await api(`/api/workspaces/${encodeURIComponent(id)}`, { method: "DELETE" });
    toast("Workspace deleted", "ok");
    await load();
  } catch (e) { toast("Delete failed: " + e.message, "err"); }
}
