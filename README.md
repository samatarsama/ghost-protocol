<p align="center">
  <img src="frontend/assets/logo/ghost-protocol-logo-stacked-tagline-dark.svg#gh-dark-mode-only" width="420" alt="Ghost Protocol">
  <img src="frontend/assets/logo/ghost-protocol-logo-stacked-tagline-light.svg#gh-light-mode-only" width="420" alt="Ghost Protocol">
</p>

<p align="center">
  <strong>Self-hosted reconnaissance and AI-assisted pentesting platform.</strong><br>
  <em>Scope-first. Local-first. Codex-controllable.</em>
</p>

<p align="center">
  <img alt="License" src="https://img.shields.io/badge/license-Apache%202.0-A8FF3E?style=flat-square">
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-A8FF3E?style=flat-square">
  <img alt="Tests" src="https://img.shields.io/badge/tests-350%2B%20passing-A8FF3E?style=flat-square">
  <img alt="MCP tools" src="https://img.shields.io/badge/MCP%20tools-87-A8FF3E?style=flat-square">
  <img alt="Tabs" src="https://img.shields.io/badge/tabs-23-A8FF3E?style=flat-square">
</p>

---

> ⚠️ **For authorized security testing only.** Ghost Protocol is designed to be run against systems you own or have explicit written permission to test (for example a published vulnerability disclosure program). Running it against anyone else's infrastructure is illegal in most jurisdictions. The scope-enforcement design helps you stay within authorization, but the responsibility is yours. The authors accept no liability for misuse.

## What it is

Ghost Protocol is a reconnaissance and pentesting platform you run on your own machine for authorized VDP and bug-bounty work. It takes what pentesters normally stitch together from a dozen CLI tools (nmap, sqlmap, nikto, subfinder, gau, nuclei, Burp Repeater, msfconsole) and puts them behind one scope-enforced web UI with an audit trail.

Everything that touches a target goes through a strict, literal scope check first. Nothing moves unless the operator has written down what is in scope.

An external AI (Codex, Claude Desktop, any Model Context Protocol client) can drive the whole platform through 87 typed tools, under the same scope boundaries that bind a human user. The AI cannot disable scope enforcement.

## At a glance

<table>
<tr>
<td width="50%"><img src="docs/screenshots/tab_dashboard.png" alt="Dashboard"></td>
<td width="50%"><img src="docs/screenshots/tab_reports.png" alt="Reports with findings"></td>
</tr>
<tr>
<td align="center"><em>Dashboard with engagement progress and job queue</em></td>
<td align="center"><em>Findings with mark-for-deeper-testing workflow</em></td>
</tr>
<tr>
<td width="50%"><img src="docs/screenshots/workflow_deep_dive.png" alt="AI Deep Dive"></td>
<td width="50%"><img src="docs/screenshots/workflow_repeater_send.png" alt="Repeater"></td>
</tr>
<tr>
<td align="center"><em>AI Deep Dive: prioritization and attack chains</em></td>
<td align="center"><em>Burp-style HTTP Repeater with scope-checked send</em></td>
</tr>
</table>

See the **[visual guide](docs/GUIDE.md)** for a tab-by-tab walkthrough of all 23 tabs with screenshots.

## Why it exists

Three things that are hard with the standard CLI stack:

**1. Scope discipline.** Mixing tools across terminals, it is easy to fat-finger a target or forget that a subdomain is out of scope. Ghost Protocol refuses every operation that is not explicitly in the loaded scope, and records every bypass in an audit log.

**2. Evidence collection.** A good bug-bounty report needs the exact request that proved a bug, the response, and the trail of how you got there. Ghost Protocol captures all of it automatically into three audit streams (Traffic, Commands, LLM Records), with secrets redacted before storage.

**3. AI as assistant, not autopilot.** LLMs are useful at triage and planning but dangerous when let loose. Ghost Protocol has four explicit AI modes: `plan_only` (no execution), `approve_each` (pause per step), `autonomous_with_marks` (AI may mark findings, nothing else), `autonomous` (runs through, pauses on critical). Destructive tools never run unapproved in the default mode.

## Features

| Area | What you get |
|---|---|
| **Reconnaissance** | Passive subdomain enumeration (7 sources), Shodan lookups, 229 curated Google/Bing dorks across 26 categories, a read-only crawler with a SQLite FTS5 search index |
| **Detection** | Five standalone scanners (port, SQLi, XSS, prompt-injection, HTTP fuzzer), an OWASP Top 10 hunter, 14 Metasploit-style check modules, HTTP version fingerprinting mapped to CVEs with an A to F grade |
| **Inspection** | A Burp-style HTTP repeater with curl import/export, request/response diff, and send-to-repeater from the audit log |
| **Workflow** | Structured engagements with goals and progress, workspaces for multi-engagement isolation, a unified asset inventory, SSE notifications |
| **Reporting** | Append-only findings store with mark-for-deeper-testing, status flow, notes history, and HTML/Markdown/JSON export |
| **Audit** | Three streams capture every HTTP request, tool invocation, and LLM call, with secret redaction before storage |
| **AI assistance** | Chat assistant with scope-aware context chips, Deep Dive in Reports for prioritization and attack-chain analysis, autonomous engagement runner with four safety modes |
| **Agent integration** | Model Context Protocol server exposes 87 tools; Codex, Claude Desktop, or any MCP client can drive the platform |

## Safety design

- **Strict literal scope enforcement** on every network-touching call. Subdomains of an authorized host are not automatically in scope; list each one explicitly.
- **Audited, time-boxed bypass** for when engagement scope changes faster than the JSON file. Requires an explicit confirmation string, a reason, and auto-reactivates on a timer. Every event appended to `reports/scope_overrides.jsonl`.
- **Detection-only module framework** that refuses to load modules declared `exploit`, `payload`, `post_exploitation`, or `credential_bruteforce`. For weaponization, use Metasploit on your own terminal.
- **AI cannot disable safety.** The scope bypass toggle is not exposed via MCP. Destructive tools require per-step approval unless the operator explicitly picks an autonomous mode.
- **Secrets redacted** from audit logs and LLM prompts via pattern-based masking (Authorization, Cookie, Bearer, API keys, passwords).

## Install

Python 3.10 or newer.

```bash
git clone https://github.com/samatarsama/ghost-protocol.git
cd ghost-protocol
pip install -r requirements.txt
bash scripts/start.sh
```

Open http://127.0.0.1:8900/ in a browser.

## First-time setup

1. **Scope tab**, load the example scope (loopback only) or paste your own JSON
2. **Workspaces tab**, create a workspace for the engagement and activate it
3. **Engagements tab**, create an engagement manually or via AI Compose
4. Begin work: Recon → Dorks → Scanners → Modules → Repeater → Reports

Full walkthrough with screenshots in the [visual guide](docs/GUIDE.md).

## Documentation

All documentation lives under [`docs/`](docs/).

- **[Visual guide](docs/GUIDE.md)** - tab-by-tab walkthrough with 27 screenshots. Start here.
- **[Full technical reference](docs/FULL_DOCUMENTATION.md)** - consolidated reference, 41 KB single file.
- **[docs/README.md](docs/README.md)** - index of per-module documentation.
- Per-module: [backend](docs/backend.md), [frontend](docs/frontend.md), [recon](docs/recon.md), [search](docs/search.md), [modkit](docs/modkit.md), [owasp](docs/owasp.md), [versions](docs/versions.md), [dorks](docs/dorks.md), [repeater](docs/repeater.md), [reports](docs/reports.md), [engagements](docs/engagements.md), [ai_runner](docs/ai_runner.md), [deep_dive](docs/deep_dive.md), [audit](docs/audit.md), [platform](docs/platform.md), [mcp](docs/mcp.md).

## Architecture

```
ghost_protocol/
├── backend/            FastAPI, scope, LLM, jobs, 18 routers, 15 modules
├── frontend/           Vanilla HTML / CSS / ES modules, 23 tabs
├── tools/              Standalone scanner CLIs (fuzzer, port, sqli, xss, prompt-injection)
├── scope/              Example scope + loaded scope
├── reports/            Findings, marks, audit logs, snapshots
├── docs/               All documentation + screenshots
└── scripts/            Start, MCP launcher, E2E test
```

## Tests

```bash
cd backend
for m in modules.reports modules.recon modules.intel modules.owasp modules.search \
         modules.modkit modules.repeater modules.engagements modules.workspaces \
         modules.assets modules.notifications modules.audit modules.ai_runner; do
    python3 -m unittest $m -v
done
python3 tests_mcp.py
```

End-to-end acceptance: `python3 scripts/e2e_test.py`

## MCP integration

Point Codex or Claude Desktop at `scripts/mcp_stdio.sh`. Config examples in `scripts/codex_mcp_config.example.json` and `scripts/claude_desktop_mcp_config.example.json`.

Full MCP reference in [docs/mcp.md](docs/mcp.md).

## Theme

Dark theme by default. A toggle in the top bar switches to light; the choice persists per browser.

<p align="center">
  <img src="docs/screenshots/workflow_light_theme.png" width="700" alt="Light theme">
</p>

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The explicit non-goals: no working exploits, no payload generators, no post-exploitation modules. The module registry refuses those kinds.

## Security

Issues in Ghost Protocol itself: see [SECURITY.md](SECURITY.md). Issues in a target you test with it: use the target's own disclosure channel.

## License

Apache 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
