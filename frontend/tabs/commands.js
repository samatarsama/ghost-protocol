/* Commands tab, "shell history" of the suite: every audited tool invocation
   (GET /api/audit/commands). Shares the log viewer from traffic.js. */

import { el } from "/app.js";
import { createLogView, badge, kv, block, fmtClock, fmtDur, fmtNum, TIME_FILTER } from "/tabs/traffic.js";

const STATUS_KIND = { ok: "ok", error: "bad", denied: "warn" };
const ACTOR_KIND = { user: "", agent: "ai", scheduled: "info", system: "" };

const ACTION_GROUPS = ["scanners", "reports", "scope", "recon", "search", "owasp", "versions", "dorks", "chat", "audit"];

export async function renderCommands(view) {
  return createLogView(view, {
    stream: "commands",
    title: "Commands",
    sub: "what was run, by whom, against what, and how it ended",
    empty: "no commands recorded for these filters",
    filters: [
      { key: "action", label: "action", type: "select",
        options: [["", "all actions"], ...ACTION_GROUPS.map((g) => [`${g}.*`, `${g}.*`])],
        dynamic: (s) => [...new Set(Object.keys(s.by_action || {}).map((a) => `${a.split(".")[0]}.*`))] },
      { key: "actor", label: "actor", type: "select",
        options: [["", "anyone"], ["user", "user"], ["agent", "agent"], ["scheduled", "scheduled"], ["system", "system"]] },
      { key: "status", label: "status", type: "select",
        options: [["", "any status"], ["ok", "ok"], ["error", "error"], ["denied", "denied"]] },
      { key: "q", label: "contains", type: "text", grow: true, placeholder: "target, action, result…" },
      TIME_FILTER,
    ],
    columns: [
      { label: "time", cell: (r) => el("span", { class: "aud-time", title: r.at, text: fmtClock(r.at) }) },
      { label: "actor", cell: (r) => badge(r.actor || "user", ACTOR_KIND[r.actor] ?? "") },
      { label: "source", cell: (r) => el("span", { class: "tag", text: r.source || "api" }) },
      { label: "action", cell: (r) => el("span", { class: "mono", text: r.action || "" }) },
      { label: "target", cell: (r) => el("td", { class: "aud-clip-sm mono", title: r.target || "", text: r.target || "-" }) },
      { label: "result", cell: (r) => el("td", { class: "aud-clip", title: r.result_summary || "", text: r.result_summary || "" }) },
      { label: "status", cell: (r) => badge(r.status || "ok", STATUS_KIND[r.status] ?? "") },
    ],
    stats: (s) => {
      const by = s.by_status || {};
      const top = Object.entries(s.by_action || {}).slice(0, 3);
      return [
        ["commands", fmtNum(s.total)],
        ["ok", fmtNum(by.ok || 0)],
        ["error", fmtNum(by.error || 0), by.error ? "bad" : ""],
        ["denied", fmtNum(by.denied || 0), by.denied ? "warn" : ""],
        ...(s.by_actor?.agent ? [["by agent", fmtNum(s.by_actor.agent)]] : []),
        ...top.map(([action, n]) => [action, fmtNum(n)]),
      ];
    },
    detailTitle: (r) => r.action || "command",
    detail: (r) => [
      kv([
        ["id", r.id],
        ["time", new Date(r.at).toLocaleString() + ` (${r.at})`],
        ["actor", r.actor],
        ["source", r.source],
        ["action", r.action],
        ["status", badge(r.status || "ok", STATUS_KIND[r.status] ?? "")],
        ["duration", r.duration_ms == null ? null : fmtDur(r.duration_ms)],
        ["workspace", r.workspace_id],
      ]),
      block("Target", r.target || "-"),
      block("Result", r.result_summary || "-"),
      block("Params", JSON.stringify(r.params ?? {}, null, 2), { note: "secrets are stored as <redacted>" }),
    ],
  });
}
