/* Settings tab, grouped, read-only view of every env-var the suite respects.
   Sensitive keys show ***<last-4>. Read-only: changing an env var needs a
   restart (noted in the banner). GET /api/settings · /{key} */

import { apiGet, el, clear, esc, isModuleMissing } from "/app.js";

const CAT_TITLE = {
  llm: "LLM", shodan: "Shodan", nvd: "NVD / Intel", scope: "Scope",
  bypass: "Scope Bypass", paths: "Paths", server: "Server / MCP",
};

const CSS = `
.st-note { border:1px solid var(--amber,#e0a73a); color:var(--amber,#e0a73a);
  border-radius:8px; padding:8px 11px; font-size:12.5px; margin-bottom:14px; background:rgba(224,167,58,.07); }
.st-group { margin-bottom:16px; }
.st-group h2 { font-size:13px; color:var(--fg-dim,#9aa4b2); text-transform:uppercase; letter-spacing:.04em;
  border-bottom:1px solid var(--border-soft,#2a2f3a); padding-bottom:5px; margin-bottom:8px; }
.st-tbl { width:100%; border-collapse:collapse; font-size:12.5px; }
.st-tbl td { padding:6px 8px; border-bottom:1px solid var(--border-soft,#222); vertical-align:top; }
.st-key { font-family:var(--mono,monospace); font-weight:600; white-space:nowrap; }
.st-val { font-family:var(--mono,monospace); }
.st-val.unset { color:var(--fg-dim,#9aa4b2); font-style:italic; }
.st-val.secret { color:var(--amber,#e0a73a); }
.st-desc { color:var(--fg-dim,#9aa4b2); }
.st-def { color:var(--fg-dim,#9aa4b2); font-family:var(--mono,monospace); font-size:11.5px; }
.st-badge { font-size:10px; border:1px solid var(--border-soft,#2a2f3a); border-radius:5px; padding:0 5px; margin-left:5px; }
`;

function injectCSS() {
  if (document.getElementById("st-style")) return;
  document.head.append(el("style", { id: "st-style", text: CSS }));
}

export async function renderSettings(view) {
  injectCSS();
  view.append(el("div", { class: "page-head" }, [
    el("h1", { text: "Settings" }),
    el("span", { class: "sub", text: "environment configuration (read-only)" }),
  ]));

  const host = el("div", { id: "st-host" }, el("div", { class: "empty", text: "loading…" }));
  view.append(el("div", { class: "panel" }, host));

  let data;
  try {
    data = await apiGet("/api/settings");
  } catch (e) {
    clear(host);
    host.append(el("div", {
      class: "notice " + (isModuleMissing(e) ? "notice-warn" : "notice-err"),
      text: isModuleMissing(e) ? "settings module not loaded yet" : "failed to load: " + e.message,
    }));
    return;
  }
  clear(host);
  host.append(el("div", { class: "st-note",
    text: "⚠ Read-only. These are environment variables, changing one requires a server restart." }));

  const grouped = data.grouped || {};
  const cats = data.categories || Object.keys(grouped);
  for (const cat of cats) {
    const rows = grouped[cat] || [];
    if (!rows.length) continue;
    const trs = rows.map((s) => {
      let valClass = "st-val";
      if (s.sensitive) valClass += " secret";
      else if (!s.is_set) valClass += " unset";
      const valText = s.sensitive ? s.current : (s.is_set ? s.current : s.current + " (default)");
      return el("tr", {}, [
        el("td", {}, [
          el("span", { class: "st-key", text: s.key }),
          s.sensitive ? el("span", { class: "st-badge", text: "secret" }) : null,
        ]),
        el("td", {}, [
          el("div", { class: valClass, text: valText }),
          el("div", { class: "st-desc", text: s.description }),
          el("div", { class: "st-def", text: "default: " + (s.default || "-") }),
        ]),
      ]);
    });
    host.append(el("div", { class: "st-group" }, [
      el("h2", { text: CAT_TITLE[cat] || cat }),
      el("table", { class: "st-tbl" }, el("tbody", {}, trs)),
    ]));
  }
}
