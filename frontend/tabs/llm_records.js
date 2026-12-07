/* LLM Records tab, every call to the LLM (GET /api/audit/llm): chat, AI triage,
   AI generate. Shares the log viewer from traffic.js.

   Spend estimate: PRICES is a small hardcoded reference table (USD per 1M
   tokens). It is INDICATIVE ONLY, list prices change, and local / proxy /
   MCP backends are billed differently or not at all. Models missing from the
   table, and calls without token counts (streamed and dry-run calls), get no
   estimate. */

import { el } from "/app.js";
import { createLogView, badge, kv, block, fmtClock, fmtDur, fmtNum, TIME_FILTER } from "/tabs/traffic.js";

export const PRICES = {              // USD per 1,000,000 tokens
  "gpt-4o-mini": { prompt: 0.15, completion: 0.60 },
  "gpt-4o":      { prompt: 2.50, completion: 10.00 },
};

/** Price entry for a model id; dated variants ("gpt-4o-2024-08-06") match by longest prefix. */
function priceFor(model) {
  const m = String(model || "").toLowerCase();
  const key = Object.keys(PRICES).sort((a, b) => b.length - a.length)
    .find((k) => m === k || m.startsWith(k + "-"));
  return key ? PRICES[key] : null;
}

/** Estimated USD for token counts, or null when it cannot be estimated. */
export function estimateCost(model, tokensPrompt, tokensCompletion) {
  const price = priceFor(model);
  if (!price || (tokensPrompt == null && tokensCompletion == null)) return null;
  return ((tokensPrompt || 0) * price.prompt + (tokensCompletion || 0) * price.completion) / 1e6;
}

function fmtUsd(v) {
  if (v === 0) return "$0";
  return v < 0.01 ? `$${v.toFixed(4)}` : `$${v.toFixed(2)}`;
}

function spendBadge(cost) {
  const b = badge(`≈ ${fmtUsd(cost)}`, "ai");
  b.title = "Indicative estimate from a hardcoded reference price table, not a bill";
  return b;
}

function tokensCell(r) {
  if (r.tokens_prompt == null && r.tokens_completion == null) return el("span", { class: "muted", text: "-" });
  const cost = estimateCost(r.model, r.tokens_prompt, r.tokens_completion);
  return el("span", {}, [
    el("span", { class: "mono", title: "prompt → completion tokens",
      text: `${fmtNum(r.tokens_prompt ?? 0)} → ${fmtNum(r.tokens_completion ?? 0)}` }),
    cost == null ? null : " ",
    cost == null ? null : spendBadge(cost),
  ]);
}

const BACKEND_KIND = { openai: "info", mcp: "ai", dry_run: "", none: "bad" };

function lenNote(shown, full) {
  const kept = String(shown || "").replace(/… \(truncated\)$/, "").length;
  return full > kept ? `stored first ${fmtNum(kept)} of ${fmtNum(full)} chars` : "";
}

export async function renderLlmRecords(view) {
  return createLogView(view, {
    stream: "llm",
    title: "LLM Records",
    sub: "every prompt sent to the model and what came back",
    empty: "no LLM calls recorded for these filters",
    filters: [
      { key: "source", label: "source", type: "select",
        options: [["", "all sources"], ...["chat", "ai_triage_sqli", "ai_triage_xss", "ai_summary_port",
          "ai_judge", "ai_generate", "other"].map((s) => [s, s])],
        dynamic: (s) => Object.keys(s.by_source || {}) },
      { key: "backend", label: "backend", type: "select",
        options: [["", "any backend"], ["openai", "openai"], ["mcp", "mcp"], ["dry_run", "dry-run"], ["none", "none"]] },
      { key: "q", label: "prompt / response contains", type: "text", grow: true, placeholder: "search text…" },
      TIME_FILTER,
    ],
    columns: [
      { label: "time", cell: (r) => el("span", { class: "aud-time", title: r.at, text: fmtClock(r.at) }) },
      { label: "source", cell: (r) => el("span", { class: "tag", text: r.source || "other" }) },
      { label: "backend / model", cell: (r) => el("span", {}, [
        badge(r.backend || "none", BACKEND_KIND[r.backend] ?? ""),
        r.model && r.model !== r.backend ? el("span", { class: "mono small", style: "margin-left:6px", text: r.model }) : null,
        r.error ? el("span", { class: "aud-mismatch", title: r.error, text: "!" }) : null,
      ]) },
      { label: "duration", num: true, cell: (r) => fmtDur(r.duration_ms) },
      { label: "tokens", cell: (r) => tokensCell(r) },
      { label: "user prompt", cell: (r) => el("td", { class: "aud-clip", title: (r.user || "").slice(0, 400),
        text: (r.user || "").replace(/\s+/g, " ").slice(0, 160) }) },
    ],
    stats: (s) => {
      let cost = 0, priced = false;
      for (const [model, m] of Object.entries(s.by_model || {})) {
        if (!m.calls_with_tokens) continue;
        const c = estimateCost(model, m.tokens_prompt, m.tokens_completion);
        if (c != null) { cost += c; priced = true; }
      }
      const t = s.tokens || {};
      return [
        ["calls", fmtNum(s.total)],
        ["avg duration", fmtDur(Math.round(s.avg_duration_ms || 0))],
        ["errors", fmtNum(s.errors || 0), s.errors ? "bad" : ""],
        ...Object.entries(s.by_backend || {}).map(([b, n]) => [b, fmtNum(n)]),
        ...(t.calls_with_tokens ? [["tokens", `${fmtNum(t.prompt)} in · ${fmtNum(t.completion)} out`]] : []),
        ...(priced ? [["est. spend (indicative)", `≈ ${fmtUsd(cost)}`]] : []),
      ];
    },
    detailTitle: (r) => `${r.source || "llm"} call`,
    detail: (r) => {
      const cost = estimateCost(r.model, r.tokens_prompt, r.tokens_completion);
      return [
        kv([
          ["id", r.id],
          ["time", new Date(r.at).toLocaleString() + ` (${r.at})`],
          ["source", r.source],
          ["backend", badge(r.backend || "none", BACKEND_KIND[r.backend] ?? "")],
          ["model", r.model],
          ["mode", r.stream ? "streamed" : "single response"],
          ["duration", fmtDur(r.duration_ms)],
          ["tokens", r.tokens_prompt == null && r.tokens_completion == null ? "not reported"
            : `${fmtNum(r.tokens_prompt ?? 0)} prompt · ${fmtNum(r.tokens_completion ?? 0)} completion`],
          ["est. spend", cost == null ? null : spendBadge(cost)],
          ["context chips", r.context_chips ? String(r.context_chips) : null],
          ["error", r.error],
        ]),
        cost == null ? null : el("div", { class: "aud-note",
          text: "Spend is an indicative estimate from a hardcoded reference price table, not a bill." }),
        block("System prompt", r.system, { note: lenNote(r.system, r.system_len) }),
        block("User prompt", r.user, { note: lenNote(r.user, r.user_len) }),
        block("Response", r.response, { note: lenNote(r.response, r.response_len) }),
      ];
    },
  });
}
