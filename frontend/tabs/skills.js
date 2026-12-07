/* Skills tab, read-only inventory of the suite's own capabilities, grouped by
   kind. Each card shows name, description and endpoint; "Try it" jumps to the
   matching tab. GET /api/skills */

import { apiGet, el, clear, esc, isModuleMissing } from "/app.js";

// group a skill kind under a display section + the hash tab it maps to
const KIND_META = {
  scanner:   { title: "Scanners",  tab: "scanners" },
  fuzzer:    { title: "Scanners",  tab: "scanners" },
  recon:     { title: "Recon",     tab: "recon" },
  intel:     { title: "Recon",     tab: "versions" },
  search:    { title: "Search",    tab: "search" },
  reporting: { title: "Reporting", tab: "reports" },
  chat:      { title: "Reporting", tab: "chat" },
  mcp:       { title: "Platform",  tab: null },
  platform:  { title: "Platform",  tab: null },
};
// which tab a specific skill id should jump to, when it differs from the kind default
const ID_TAB = {
  "owasp.top10": "owasp",
  "recon.dorks": "dorks",
  "intel.versions": "versions",
  "intel.shodan": "recon",
  "platform.workspaces": "workspaces",
  "platform.assets": "assets",
  "platform.notifications": "notifications",
  "reporting.export": "reports",
  "reporting.mark": "reports",
};
const SECTION_ORDER = ["Scanners", "Recon", "Search", "Reporting", "Platform"];

const CSS = `
.sk-section { margin-bottom:18px; }
.sk-section h2 { font-size:14px; color:var(--fg-dim,#9aa4b2); text-transform:uppercase; letter-spacing:.04em;
  border-bottom:1px solid var(--border-soft,#2a2f3a); padding-bottom:6px; margin-bottom:10px; }
.sk-grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(280px,1fr)); gap:12px; }
.sk-card { border:1px solid var(--border-soft,#2a2f3a); border-radius:10px; background:var(--panel,#161a22); padding:12px; }
.sk-card h3 { margin:0 0 4px; font-size:14px; }
.sk-card .desc { color:var(--fg-dim,#9aa4b2); font-size:12.5px; min-height:32px; }
.sk-ep { font-family:var(--mono,monospace); font-size:11px; background:var(--panel-alt,#11151c);
  border-radius:6px; padding:3px 6px; display:inline-block; margin:6px 0; word-break:break-all; }
.sk-foot { display:flex; justify-content:space-between; align-items:center; margin-top:6px; }
.sk-scope { font-size:10.5px; color:var(--amber,#e0a73a); }
`;

function injectCSS() {
  if (document.getElementById("sk-style")) return;
  document.head.append(el("style", { id: "sk-style", text: CSS }));
}

export async function renderSkills(view) {
  injectCSS();
  view.append(el("div", { class: "page-head" }, [
    el("h1", { text: "Skills" }),
    el("span", { class: "sub", text: "capabilities this suite exposes (read-only)" }),
  ]));

  const host = el("div", { id: "sk-host" }, el("div", { class: "empty", text: "loading…" }));
  view.append(el("div", { class: "panel" }, host));

  let skills = [];
  try {
    const r = await apiGet("/api/skills");
    skills = r.skills || [];
  } catch (e) {
    clear(host);
    host.append(el("div", {
      class: "notice " + (isModuleMissing(e) ? "notice-warn" : "notice-err"),
      text: isModuleMissing(e) ? "skills module not loaded yet" : "failed to load: " + e.message,
    }));
    return;
  }
  clear(host);
  if (!skills.length) { host.append(el("div", { class: "empty", text: "no skills registered" })); return; }

  // bucket into display sections
  const sections = {};
  for (const s of skills) {
    const meta = KIND_META[s.kind] || { title: "Other", tab: null };
    (sections[meta.title] = sections[meta.title] || []).push(s);
  }
  const titles = [...SECTION_ORDER.filter((t) => sections[t]),
    ...Object.keys(sections).filter((t) => !SECTION_ORDER.includes(t))];

  for (const title of titles) {
    const grid = el("div", { class: "sk-grid" });
    for (const s of sections[title]) {
      const tab = ID_TAB[s.id] || (KIND_META[s.kind] || {}).tab;
      const sevText = (s.severity_range && s.severity_range.length)
        ? `${s.severity_range[0]}–${s.severity_range[s.severity_range.length - 1]}` : "";
      grid.append(el("div", { class: "sk-card" }, [
        el("h3", { text: s.name }),
        el("div", { class: "desc", text: s.description || "" }),
        el("div", {}, el("span", { class: "sk-ep", text: s.endpoint })),
        el("div", { class: "sk-foot" }, [
          el("div", {}, [
            s.requires_scope ? el("span", { class: "sk-scope", text: "requires scope" }) : null,
            sevText ? el("span", { class: "tag", text: sevText }) : null,
          ]),
          tab ? el("a", { class: "btn btn-sm", href: "#" + tab, text: "Try it →" }) : null,
        ]),
      ]));
    }
    host.append(el("div", { class: "sk-section" }, [el("h2", { text: title }), grid]));
  }
}
