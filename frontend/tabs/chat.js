/* Chat tab, streaming SSE chat with context chips, markdown rendering, and
   suggested-action buttons parsed from ```action {...}``` fenced blocks. */

import { apiGet, apiPost, API_BASE, el, clear, esc, state, toast, markdown, isModuleMissing } from "/app.js";

const CTX_CHIPS = [
  { id: "scope",   label: "Include current scope" },
  { id: "recon",   label: "Include latest recon results" },
  { id: "marked",  label: "Include marked findings" },
];

export async function renderChat(view) {
  view.append(el("div", { class: "page-head" }, [
    el("h1", { text: "Chat" }),
    el("span", { class: "sub", text: "LLM assistant, context-aware, streaming" }),
  ]));

  const log = el("div", { class: "chat-log", id: "chat-log" });
  const chips = el("div", { class: "chat-ctx" }, CTX_CHIPS.map((c) => {
    const chip = el("span", { class: "chip", dataset: { ctx: c.id }, text: c.label,
      onclick: () => chip.classList.toggle("on") });
    return chip;
  }));
  const ta = el("textarea", { class: "mono", id: "chat-input", rows: "1",
    placeholder: "Ask anything… (Enter to send, Shift+Enter for newline)" });
  const sendBtn = el("button", { class: "btn btn-primary", text: "Send", onclick: send });

  const wrap = el("div", { class: "chat-wrap" }, [
    log,
    chips,
    el("div", { class: "chat-input-row" }, [el("div", { style: "flex:1" }, ta), sendBtn]),
  ]);
  view.append(wrap);

  ta.addEventListener("input", () => { ta.style.height = "auto"; ta.style.height = Math.min(ta.scrollHeight, 180) + "px"; });
  ta.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); }
  });

  let busy = false;

  await loadHistory();

  async function loadHistory() {
    clear(log);
    try {
      const h = await apiGet("/api/chat/history");
      const msgs = Array.isArray(h) ? h : (h.messages || h.history || []);
      if (!msgs.length) { showWelcome(); return; }
      for (const m of msgs) addMessage(m.role || "assistant", m.content || m.text || "", false);
    } catch (e) {
      if (isModuleMissing(e)) showWelcome();
      else log.append(el("div", { class: "notice notice-err", text: "failed to load history: " + e.message }));
    }
    scrollDown();
  }

  function showWelcome() {
    log.append(el("div", { class: "empty", text: "No messages yet, start the conversation below." }));
  }

  function gatherContext() {
    const on = new Set([...chips.querySelectorAll(".chip.on")].map((c) => c.dataset.ctx));
    const ctx = [];
    if (on.has("scope") && state.scope)
      ctx.push({ role: "system", content: "Current engagement scope:\n" + JSON.stringify(state.scope, null, 2) });
    if (on.has("recon") && state.latestRecon)
      ctx.push({ role: "system", content: "Latest recon results:\n" + JSON.stringify(state.latestRecon, null, 2) });
    if (on.has("marked") && state.marked && state.marked.length)
      ctx.push({ role: "system", content: "Findings marked for deeper testing:\n" + JSON.stringify(state.marked, null, 2) });
    return ctx;
  }

  async function send() {
    if (busy) return;
    const text = ta.value.trim();
    if (!text) return;
    const welcome = log.querySelector(".empty"); if (welcome) welcome.remove();
    ta.value = ""; ta.style.height = "auto";
    addMessage("user", text, false);
    const ctxMsgs = gatherContext();
    busy = true; sendBtn.disabled = true;

    const bubble = addMessage("assistant", "", true);  // streaming placeholder
    try {
      await streamChat({ message: text, context: ctxMsgs }, (full) => {
        bubble._raw = full;
        bubble.innerHTML = markdown(full);
        scrollDown();
      });
      bubble.classList.remove("streaming");
      bubble.innerHTML = markdown(bubble._raw || "");
      renderSuggestedActions(bubble, bubble._raw || "");
    } catch (e) {
      bubble.classList.remove("streaming");
      bubble.innerHTML = "";
      bubble.append(el("div", {
        class: "notice " + (isModuleMissing(e) ? "notice-warn" : "notice-err"),
        text: isModuleMissing(e) ? "chat module not loaded yet" : "chat failed: " + (e.message || e),
      }));
    } finally {
      busy = false; sendBtn.disabled = false; ta.focus(); scrollDown();
    }
  }

  function addMessage(role, content, streaming) {
    const av = el("div", { class: "av", text: role === "user" ? "U" : "AI" });
    const bubble = el("div", { class: "bubble" + (streaming ? " streaming" : "") });
    if (streaming) bubble._raw = "";
    else { bubble.innerHTML = markdown(content); if (role === "assistant") renderSuggestedActions(bubble, content); }
    const row = el("div", { class: `msg ${role}` }, [av, el("div", {}, bubble)]);
    log.append(row);
    scrollDown();
    return bubble;
  }

  function scrollDown() { log.scrollTop = log.scrollHeight; }
}

/* ------------------------------------------- SSE streaming of POST /api/chat */
async function streamChat(body, onToken) {
  const res = await fetch(API_BASE + "/api/chat", {
    method: "POST",
    headers: { "Content-Type": "application/json", "Accept": "text/event-stream" },
    body: JSON.stringify({ ...body, stream: true }),
  });
  if (!res.ok) {
    const err = new Error("HTTP " + res.status); err.status = res.status; err.notFound = res.status === 404;
    throw err;
  }
  if (!res.body) {  // no streaming support, fall back to full text
    const data = await res.json().catch(() => null);
    onToken((data && (data.content || data.message || data.text)) || "");
    return;
  }
  const reader = res.body.getReader();
  const dec = new TextDecoder();
  let buf = "", full = "";
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    const events = buf.split(/\n\n/);
    buf = events.pop();                    // keep incomplete trailer
    for (const evt of events) {
      for (const line of evt.split(/\n/)) {
        const m = line.match(/^data:\s?(.*)$/);
        if (!m) continue;
        const payload = m[1];
        if (payload === "[DONE]") return;
        let token = payload;
        try {                              // accept {token|delta|content} or raw text
          const j = JSON.parse(payload);
          token = j.token ?? j.delta ?? j.content ?? j.text ?? "";
        } catch { /* raw text token */ }
        full += token;
        onToken(full);
      }
    }
  }
  if (buf.trim()) { full += buf; onToken(full); }
}

/* ----------------------------- suggested actions from ```action {...}``` */
function renderSuggestedActions(bubble, raw) {
  const actions = [];
  const re = /```action\s*\n([\s\S]*?)```/g;
  let m;
  while ((m = re.exec(raw))) {
    try { actions.push(JSON.parse(m[1].trim())); } catch { /* skip malformed */ }
  }
  if (!actions.length) return;
  const row = el("div", { class: "suggested" });
  for (const a of actions) {
    const btn = el("button", { class: "btn btn-sm", text: actionLabel(a),
      onclick: () => runAction(a, btn) });
    row.append(btn);
  }
  bubble.parentNode.append(row);
}

function actionLabel(a) {
  switch (a.action) {
    case "run_recon": return `Run recon on ${a.target || "?"}`;
    case "run_shodan": return `Shodan lookup ${a.target || "?"}`;
    case "run_scanner": return `Run ${a.scanner || "scanner"} on ${a.target || a.url || "?"}`;
    case "load_scope": return "Load scope";
    case "mark": return `Mark ${a.target || "?"}`;
    default: return a.label || `Run ${a.action || "action"}`;
  }
}

async function runAction(a, btn) {
  btn.disabled = true;
  try {
    switch (a.action) {
      case "run_recon":
        await apiPost("/api/recon/subdomains", { domain: a.target, sources: a.sources, brute: !!a.brute });
        toast(`Started recon on ${a.target}`, "ok"); location.hash = "#recon"; break;
      case "run_shodan":
        await apiPost("/api/recon/shodan", { target: a.target });
        toast(`Started Shodan lookup ${a.target}`, "ok"); location.hash = "#recon"; break;
      case "run_scanner":
        await apiPost(`/api/scanners/${a.scanner}`, a.params || { target: a.target, url: a.url });
        toast(`Started ${a.scanner}`, "ok"); location.hash = "#scanners"; break;
      case "mark":
        await apiPost("/api/reports/mark", { target: a.target, kind: a.kind || "chat", note: a.note || "", source: "chat" });
        toast(`Marked ${a.target}`, "ok"); break;
      case "load_scope":
        location.hash = "#scope"; break;
      default:
        toast("Unknown action: " + a.action, "err");
    }
    btn.textContent = "✓ " + btn.textContent;
  } catch (e) {
    btn.disabled = false;
    toast(isModuleMissing(e) ? "module not loaded yet" : "action failed: " + e.message, "err");
  }
}
