/* ===========================================================================
   ai_runner.js, AI Engagement Runner monitor.

   Control panel + live monitor for autonomous runs:
     - table of active runs (status, budget bars, stop)
     - selected run detail (plan, step log with verdict/scope/result, reasoning)
     - approval panel when a run is waiting_approval
     - live SSE feed from /runs/{id}/stream
     - pause/resume/stop controls + a mode note
   Deep link: #ai_runner?run=run_xxxx opens that run.
   =========================================================================== */
import { api, apiGet, apiPost, el, clear, toast, fmtTime, esc, isModuleMissing } from "/app.js";

const BASE = "/api/ai_runner";

const STATUS_PILL = {
  planning: "amber", running: "green", waiting_approval: "amber",
  paused: "amber", completed: "muted", stopped: "red", failed: "red",
};
const TERMINAL = new Set(["completed", "stopped", "failed"]);

function injectStyles() {
  if (document.getElementById("ai-runner-styles")) return;
  const css = `
  .air-wrap { display:grid; grid-template-columns: 1fr 340px; gap:16px; }
  .air-main { min-width:0; }
  .air-step { border:1px solid var(--border,#2a2a2a); border-radius:8px; padding:8px 10px; margin:6px 0; }
  .air-step .air-step-head { display:flex; gap:8px; align-items:center; flex-wrap:wrap; }
  .air-step .air-tool { font-family:monospace; font-weight:600; }
  .air-step pre { white-space:pre-wrap; word-break:break-word; margin:6px 0 0; font-size:12px;
                  background:var(--bg2,#111); padding:6px; border-radius:6px; max-height:180px; overflow:auto; }
  .air-reason { font-size:12px; color:var(--muted,#999); margin-top:4px; font-style:italic; }
  .air-bar { height:6px; background:var(--bg2,#222); border-radius:4px; overflow:hidden; margin:2px 0; }
  .air-bar > i { display:block; height:100%; background:var(--accent,#5b9); }
  .air-bar.warn > i { background:#c84; }
  .air-feed { font-family:monospace; font-size:11px; background:var(--bg2,#0c0c0c);
              border:1px solid var(--border,#2a2a2a); border-radius:8px; padding:8px; height:360px; overflow:auto; }
  .air-feed div { padding:1px 0; border-bottom:1px solid rgba(255,255,255,.04); }
  .air-approve { border:1px solid #c84; border-radius:8px; padding:12px; margin:10px 0; background:rgba(200,130,60,.08); }
  .air-v-allow { color:#5b9; } .air-v-approve { color:#c84; } .air-v-deny { color:#d55; }
  .air-sc-in_scope { color:#5b9; } .air-sc-out_of_scope { color:#d55; } .air-sc-bypass_on { color:#c84; }
  table.air-runs td, table.air-runs th { padding:5px 8px; border-bottom:1px solid var(--border,#2a2a2a); font-size:13px; }
  `;
  document.head.append(el("style", { id: "ai-runner-styles", html: css }));
}

function budgetBar(used, cap, label) {
  const frac = cap ? Math.min(1, (used || 0) / cap) : 0;
  const bar = el("div", { class: "air-bar" + (frac > 0.8 ? " warn" : "") },
    el("i", { style: `width:${Math.round(frac * 100)}%` }));
  return el("div", {}, [
    el("div", { class: "small muted", text: `${label}: ${used || 0}/${cap}` }), bar,
  ]);
}

export async function renderAiRunner(view) {
  injectStyles();
  const ui = { alive: true, selected: null, es: null, pollTimer: null };

  const qp = new URLSearchParams((location.hash.split("?")[1] || ""));
  ui.selected = qp.get("run") || null;

  const activeHost = el("div", {}, el("div", { class: "empty", text: "loading…" }));
  const detailHost = el("div", { class: "air-main" }, el("div", { class: "muted small", text: "Select a run." }));
  const feedHost = el("div", { class: "air-feed" }, el("div", { text: "- live feed -" }));

  view.append(
    el("div", { class: "page-head" }, [
      el("div", {}, [
        el("h1", { text: "AI Runner" }),
        el("span", { class: "sub", text: "autonomous engagement runs, monitor, approve, stop" }),
      ]),
      el("button", { class: "btn", type: "button", text: "↻ Refresh", onclick: () => reloadActive() }),
    ]),
    el("div", { class: "panel" }, [el("h3", { class: "eng-h", text: "Active runs" }), activeHost]),
    el("div", { class: "air-wrap" }, [
      el("div", { class: "panel air-main" }, detailHost),
      el("div", { class: "panel" }, [el("h3", { class: "eng-h", text: "Live feed" }), feedHost]),
    ]),
  );

  async function reloadActive() {
    try {
      const { active = [] } = await apiGet(`${BASE}/active`);
      if (!ui.alive) return;
      drawActive(active);
    } catch (e) {
      if (!ui.alive) return;
      clear(activeHost).append(el("div", {
        class: "notice " + (isModuleMissing(e) ? "notice-warn" : "notice-err"),
        text: isModuleMissing(e) ? "AI runner module not loaded yet" : "failed to load: " + (e.message || e),
      }));
    }
  }

  function drawActive(active) {
    clear(activeHost);
    if (!active.length) { activeHost.append(el("div", { class: "muted small", text: "No active runs." })); return; }
    const rows = active.map((r) => {
      const caps = r.budget_caps || {};
      const used = r.budget_used || {};
      const openBtn = el("button", { class: "btn btn-sm", type: "button", text: "Open",
        onclick: () => select(r.id) });
      const stopBtn = el("button", { class: "btn btn-sm btn-ghost", type: "button", text: "■ Stop",
        onclick: () => doStop(r.id) });
      return el("tr", {}, [
        el("td", {}, el("span", { class: "mono small", text: r.id })),
        el("td", {}, el("span", { class: `pill pill-${STATUS_PILL[r.status] || "muted"}` },
          [el("span", { class: "dot" }), el("span", { class: "pill-txt", text: r.status })])),
        el("td", { class: "small", text: r.mode }),
        el("td", {}, [
          budgetBar(Math.round((used.seconds || 0) / 60), caps.max_minutes, "min"),
          budgetBar(used.llm_calls, caps.max_llm_calls, "llm"),
          budgetBar(used.tool_calls, caps.max_tool_calls, "tool"),
        ]),
        el("td", { class: "small muted", text: fmtTime(r.started_at) }),
        el("td", {}, el("div", { style: "display:flex;gap:4px" }, [openBtn, stopBtn])),
      ]);
    });
    const tbl = el("table", { class: "air-runs", style: "width:100%" }, [
      el("thead", {}, el("tr", {}, ["run", "status", "mode", "budget", "started", ""].map((h) => el("th", { text: h })))),
      el("tbody", {}, rows),
    ]);
    activeHost.append(tbl);
  }

  async function select(runId) {
    ui.selected = runId;
    const h = location.hash.split("?")[0];
    history.replaceState(null, "", `${h}?run=${encodeURIComponent(runId)}`);
    await loadDetail();
    openFeed();
  }

  async function loadDetail() {
    if (!ui.selected) return;
    try {
      const run = await apiGet(`${BASE}/runs/${encodeURIComponent(ui.selected)}`);
      if (!ui.alive) return;
      drawDetail(run);
    } catch (e) {
      clear(detailHost).append(el("div", { class: "notice notice-err", text: "load failed: " + (e.message || e) }));
    }
  }

  function verdictSpan(s) {
    return el("span", { class: "air-v-" + (s.verdict || ""), text: s.verdict || "" });
  }

  function drawDetail(run) {
    clear(detailHost);
    const caps = {
      max_minutes: run.config?.max_minutes, max_llm_calls: run.config?.max_llm_calls,
      max_tool_calls: run.config?.max_tool_calls,
    };
    detailHost.append(el("div", { style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap" }, [
      el("h3", { class: "eng-h", style: "margin:0", text: run.id }),
      el("span", { class: `pill pill-${STATUS_PILL[run.status] || "muted"}` },
        [el("span", { class: "dot" }), el("span", { class: "pill-txt", text: run.status })]),
      el("span", { class: "tag", text: run.config?.mode || "" }),
      run.stop_reason ? el("span", { class: "small muted", text: run.stop_reason }) : null,
    ]));

    // controls
    const controls = el("div", { class: "btn-row", style: "margin:8px 0" }, []);
    if (!TERMINAL.has(run.status)) {
      controls.append(el("button", { class: "btn btn-sm btn-ghost", type: "button", text: "■ Stop",
        onclick: () => doStop(run.id) }));
    }
    if (run.status === "paused") {
      controls.append(el("button", { class: "btn btn-sm", type: "button", text: "▶ Resume",
        onclick: () => doResume(run.id) }));
    }
    detailHost.append(controls);

    // budget
    detailHost.append(el("div", { style: "display:flex;gap:12px;margin:6px 0" }, [
      budgetBar(Math.round((run.budget_used?.seconds || 0) / 60), caps.max_minutes, "minutes"),
      budgetBar(run.budget_used?.llm_calls, caps.max_llm_calls, "llm calls"),
      budgetBar(run.budget_used?.tool_calls, caps.max_tool_calls, "tool calls"),
    ]));

    // approval panel
    if (run.status === "waiting_approval" && run.pending_approval) {
      detailHost.append(approvalPanel(run));
    }

    // plan
    if ((run.plan || []).length) {
      detailHost.append(el("h4", { class: "eng-h", text: "Plan" }));
      detailHost.append(el("ul", {}, run.plan.map((p) =>
        el("li", { class: "small", text: p.title || p.tool || JSON.stringify(p) }))));
    }

    // steps
    detailHost.append(el("h4", { class: "eng-h", text: `Steps (${(run.steps || []).length})` }));
    if (!(run.steps || []).length) {
      detailHost.append(el("div", { class: "muted small", text: "No steps yet." }));
    }
    for (const s of run.steps || []) {
      const argsStr = JSON.stringify(s.args || {});
      const body = el("div", { class: "air-step" }, [
        el("div", { class: "air-step-head" }, [
          el("span", { class: "small muted", text: `#${s.n}` }),
          el("span", { class: "air-tool", text: s.tool || "(done)" }),
          el("span", { class: "tag", text: s.outcome }),
          verdictSpan(s),
          s.scope_verdict ? el("span", { class: "air-sc-" + s.scope_verdict, text: "scope:" + s.scope_verdict }) : null,
          s.critical ? el("span", { class: "sev sev-critical", text: "critical" }) : null,
          s.duration_ms != null ? el("span", { class: "small muted", text: s.duration_ms + "ms" }) : null,
        ]),
        s.reasoning ? el("div", { class: "air-reason", text: s.reasoning }) : null,
        argsStr !== "{}" ? el("pre", { text: "args: " + argsStr }) : null,
        s.result_summary ? el("div", { class: "small", text: "→ " + s.result_summary }) : null,
        s.note ? el("div", { class: "small muted", text: s.note }) : null,
      ]);
      detailHost.append(body);
    }
  }

  function approvalPanel(run) {
    const p = run.pending_approval;
    const noteIn = el("input", { type: "text", placeholder: "note (optional)", style: "width:100%;margin:6px 0" });
    const panel = el("div", { class: "air-approve" }, [
      el("div", { html: `<strong>Approval needed</strong>, ${esc(p.reason || "destructive tool")}` }),
      el("div", { class: "air-tool", text: p.tool }),
      el("pre", { text: JSON.stringify(p.args || {}, null, 2) }),
      p.reasoning ? el("div", { class: "air-reason", text: p.reasoning }) : null,
      noteIn,
      el("div", { class: "btn-row" }, [
        el("button", { class: "btn btn-sm", style: "background:#2a7", type: "button", text: "Approve",
          onclick: () => doApprove(run.id, true, noteIn.value) }),
        el("button", { class: "btn btn-sm", style: "background:#a33", type: "button", text: "Reject",
          onclick: () => doApprove(run.id, false, noteIn.value) }),
        el("button", { class: "btn btn-sm btn-ghost", type: "button", text: "Reject & edit",
          title: "Reject, then adjust goals in the Engagements tab before resuming",
          onclick: () => doApprove(run.id, false, noteIn.value || "reject and edit") }),
      ]),
    ]);
    return panel;
  }

  async function doApprove(runId, approved, note) {
    try {
      await apiPost(`${BASE}/runs/${encodeURIComponent(runId)}/approve`, { approved, note: note || "" });
      toast(approved ? "Approved" : "Rejected", approved ? "ok" : "info");
      await loadDetail(); reloadActive();
    } catch (e) { toast("Approve failed: " + (e.body?.detail || e.message), "err"); }
  }
  async function doStop(runId) {
    try { await apiPost(`${BASE}/runs/${encodeURIComponent(runId)}/stop`, {}); toast("Stopped", "info"); await loadDetail(); reloadActive(); }
    catch (e) { toast("Stop failed: " + (e.body?.detail || e.message), "err"); }
  }
  async function doResume(runId) {
    try { await apiPost(`${BASE}/runs/${encodeURIComponent(runId)}/resume`, {}); toast("Resumed", "ok"); await loadDetail(); reloadActive(); }
    catch (e) { toast("Resume failed: " + (e.body?.detail || e.message), "err"); }
  }

  function openFeed() {
    if (ui.es) { try { ui.es.close(); } catch {} ui.es = null; }
    clear(feedHost);
    if (!ui.selected) return;
    try {
      const es = new EventSource(`${BASE}/runs/${encodeURIComponent(ui.selected)}/stream`);
      ui.es = es;
      const push = (txt) => {
        feedHost.append(el("div", { text: txt }));
        feedHost.scrollTop = feedHost.scrollHeight;
      };
      es.onmessage = (ev) => {
        try {
          const d = JSON.parse(ev.data);
          const last = d.last_step ? ` ${d.last_step.tool}:${d.last_step.outcome}` : "";
          push(`[${d.status}] steps=${d.steps} llm=${d.budget_used?.llm_calls} tool=${d.budget_used?.tool_calls}${last}`);
          loadDetail();
        } catch { push(ev.data); }
      };
      es.addEventListener("done", () => { push("- run finished -"); es.close(); reloadActive(); });
      es.onerror = () => { push("- feed closed -"); try { es.close(); } catch {} };
    } catch (e) { feedHost.append(el("div", { text: "feed unavailable: " + e.message })); }
  }

  await reloadActive();
  if (ui.selected) { await loadDetail(); openFeed(); }
  ui.pollTimer = setInterval(reloadActive, 5000);

  return () => {
    ui.alive = false;
    if (ui.pollTimer) clearInterval(ui.pollTimer);
    if (ui.es) { try { ui.es.close(); } catch {} }
  };
}
