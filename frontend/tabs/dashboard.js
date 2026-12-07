/* Dashboard tab, job counts by status, findings count, quick actions.
   Polls /api/jobs every 5s while visible. */

import { apiGet, el, clear, state, toast, isModuleMissing, fmtTime } from "/app.js";

const JOB_STATUSES = ["queued", "running", "done", "error"];

function normStatus(s) {
  s = (s || "").toLowerCase();
  if (["complete", "completed", "finished"].includes(s)) return "done";
  if (["failed"].includes(s)) return "error";
  if (["pending", "waiting"].includes(s)) return "queued";
  return JOB_STATUSES.includes(s) ? s : "queued";
}

/** Effective theme, mirrors app.js (stored choice, else system preference). */
function heroTheme() {
  const attr = document.documentElement.getAttribute("data-theme");
  if (attr === "light" || attr === "dark") return attr;
  return (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches)
    ? "light" : "dark";
}

export async function renderDashboard(view) {
  // Hero empty-state, shown until a scope is loaded.
  const heroLogo = el("img", {
    class: "hero-logo", alt: "Ghost Protocol",
    src: heroTheme() === "light"
      ? "/assets/logo/ghost-protocol-logo-stacked-tagline-light.svg"
      : "/assets/logo/ghost-protocol-logo-stacked-tagline-dark.svg",
  });
  const hero = el("div", { class: "hero-empty" }, [
    heroLogo,
    el("h1", { text: "Ready to begin" }),
    el("p", { text: "Load a scope to activate the recon framework." }),
    el("a", { class: "btn btn-primary", href: "#scope", text: "Load scope" }),
  ]);
  view.append(hero);
  function updateHero() {
    hero.style.display = state.scopeLoaded ? "none" : "";
  }
  updateHero();

  view.append(
    el("div", { class: "page-head" }, [
      el("h1", { text: "Dashboard" }),
      el("span", { class: "sub", text: "live overview, refreshes every 5s" }),
    ])
  );

  const statsRow = el("div", { class: "grid grid-auto", id: "dash-stats" });
  view.append(statsRow);

  // quick actions
  view.append(
    el("div", { class: "panel" }, [
      el("h2", { text: "Quick actions" }),
      el("div", { class: "btn-row" }, [
        el("a", { class: "btn btn-primary", href: "#recon", text: "Start recon on scope" }),
        el("a", { class: "btn", href: "#chat", text: "Open chat" }),
        el("a", { class: "btn", href: "#scope", text: "Load scope" }),
        el("a", { class: "btn btn-ghost", href: "#reports", text: "View reports" }),
      ]),
    ])
  );

  const jobsPanel = el("div", { class: "panel" }, [
    el("div", { class: "row-between" }, [
      el("h2", { text: "Recent jobs" }),
      el("span", { class: "muted small", id: "dash-updated", text: "" }),
    ]),
    el("div", { id: "dash-jobs" }, el("div", { class: "empty", text: "loading…" })),
  ]);
  view.append(jobsPanel);

  async function refresh() {
    let jobs = [];
    let findings = 0;
    try {
      jobs = await apiGet("/api/jobs");
      if (!Array.isArray(jobs)) jobs = jobs.jobs || [];
    } catch (e) {
      renderJobs(null, e);
      renderStats([], 0);
      return;
    }
    try {
      const r = await apiGet("/api/reports");
      const list = Array.isArray(r) ? r : (r.findings || Object.values(r.by_target || {}).flat());
      findings = (list || []).length;
    } catch { /* reports optional */ }
    renderStats(jobs, findings);
    renderJobs(jobs, null);
    updateHero();
    const u = document.getElementById("dash-updated");
    if (u) u.textContent = "updated " + new Date().toLocaleTimeString();
  }

  function renderStats(jobs, findings) {
    const counts = { queued: 0, running: 0, done: 0, error: 0 };
    for (const j of jobs) counts[normStatus(j.status)]++;
    const s = document.getElementById("dash-stats");
    if (!s) return;
    clear(s);
    const tile = (num, cap, cls) => el("div", { class: `stat ${cls || ""}` }, [
      el("span", { class: "num", text: String(num) }),
      el("span", { class: "cap", text: cap }),
    ]);
    s.append(
      tile(counts.running, "running", counts.running ? "warn" : ""),
      tile(counts.queued, "queued", ""),
      tile(counts.done, "done", "good"),
      tile(counts.error, "errors", counts.error ? "bad" : ""),
      tile(findings, "findings", findings ? "warn" : ""),
    );
  }

  function renderJobs(jobs, err) {
    const host = document.getElementById("dash-jobs");
    if (!host) return;
    clear(host);
    if (err) {
      host.append(el("div", {
        class: "notice " + (isModuleMissing(err) ? "notice-warn" : "notice-err"),
        text: isModuleMissing(err) ? "jobs module not loaded yet" : "failed to load jobs: " + err.message,
      }));
      return;
    }
    if (!jobs.length) { host.append(el("div", { class: "empty", text: "no jobs yet" })); return; }
    const rows = jobs.slice().reverse().slice(0, 20).map((j) => {
      const st = normStatus(j.status);
      const pillKind = st === "done" ? "green" : st === "running" ? "amber" : st === "error" ? "red" : "muted";
      return el("tr", {}, [
        el("td", { class: "mono", text: j.id ?? "-" }),
        el("td", { text: j.type || j.kind || "-" }),
        el("td", { class: "mono", text: j.target || j.domain || "-" }),
        el("td", {}, el("span", { class: `pill pill-${pillKind}` },
          el("span", { class: "pill-txt", text: st }))),
        el("td", { class: "mono small", text: j.progress != null ? `${j.progress}%` : "" }),
        el("td", { class: "small muted", text: fmtTime(j.created || j.started || j.ts) }),
      ]);
    });
    const table = el("table", { class: "tbl" }, [
      el("thead", {}, el("tr", {}, ["id", "type", "target", "status", "progress", "created"]
        .map((h) => el("th", { text: h })))),
      el("tbody", {}, rows),
    ]);
    host.append(table);
  }

  await refresh();
  const timer = setInterval(refresh, 5000);
  return () => clearInterval(timer);   // cleanup on tab switch
}
