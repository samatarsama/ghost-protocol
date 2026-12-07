# Ghost Protocol

**Self-hosted reconnaissance and AI-assisted pentesting platform for authorized VDP and bug-bounty work.**

> ⚠️ **For authorized security testing only.** Ghost Protocol is designed to be run against systems you own or have explicit written permission to test (for example a published vulnerability disclosure program). Running it against anyone else's infrastructure is illegal in most jurisdictions. The scope-enforcement design helps you stay within authorization, but the responsibility is yours. The authors accept no liability for misuse.

> **See the [visual guide](docs/GUIDE.md) for a tab-by-tab walkthrough with screenshots.**

## What it does

- **Reconnaissance**, passive subdomain enumeration, Shodan lookups, 229 curated Google/Bing dorks across 26 categories, a read-only crawler with a SQLite FTS5 search index
- **Detection**, five standalone scanners (port, SQLi, XSS, prompt-injection, HTTP fuzzer), an OWASP Top 10 hunter, 14 Metasploit-style check modules, HTTP version fingerprinting mapped to CVEs with A–F grading
- **Inspection**, a Burp-style HTTP repeater with curl import/export, request/response diff, and send-to-repeater from the audit log
- **Workflow**, structured engagements with goals and progress, workspaces for multi-engagement isolation, a unified asset inventory, SSE notifications
- **Reporting**, append-only findings store with a mark-for-deeper-testing workflow, status flow, notes history and HTML/Markdown/JSON export
- **Audit**, three streams capture every HTTP request, every tool invocation and every LLM call, with secret redaction
- **AI assistance**, a chat assistant with scope-aware context chips, an AI Deep Dive in Reports for prioritization and attack-chain analysis, and an autonomous engagement runner with four safety modes (`plan_only`, `approve_each`, `autonomous_with_marks`, `autonomous`)
- **Agent integration**, a Model Context Protocol server exposes 87 tools so Codex, Claude Desktop or any MCP client can drive the suite end-to-end under the same scope boundaries

## Safety design

- **Strict literal scope enforcement** on every network-touching call. Subdomains of an authorized host are not automatically in scope.
- **Audited, time-boxed bypass** when scope changes faster than you can edit the file. Requires an explicit confirmation string and a reason; every activation is logged.
- **Detection-only module framework** that refuses to load `exploit`, `payload`, `post_exploitation` or `credential_bruteforce` modules.
- **AI cannot disable safety.** The scope bypass is not exposed via MCP. Destructive tools require per-step approval unless the operator explicitly opts into autonomous mode.
- **All secrets redacted** from audit logs and LLM prompts via pattern-based masking.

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
3. **Engagements tab**, create an engagement; manually or via AI Compose
4. Begin work: Recon → Dorks → Scanners → Modules → Repeater → Reports

## Documentation

All documentation lives under [`docs/`](docs/).

- **[Visual guide](docs/GUIDE.md)** - tab-by-tab walkthrough with 27 screenshots. Start here.
- **[Full technical reference](docs/FULL_DOCUMENTATION.md)** - consolidated reference, 41 KB single file.
- **[docs/README.md](docs/README.md)** - index of per-module documentation.
- Per-module references: [backend](docs/backend.md), [frontend](docs/frontend.md), [scope](docs/backend.md#scope), [recon](docs/recon.md), [search](docs/search.md), [modkit](docs/modkit.md), [owasp](docs/owasp.md), [versions](docs/versions.md), [dorks](docs/dorks.md), [repeater](docs/repeater.md), [reports](docs/reports.md), [engagements](docs/engagements.md), [ai_runner](docs/ai_runner.md), [deep_dive](docs/deep_dive.md), [audit](docs/audit.md), [platform](docs/platform.md), [mcp](docs/mcp.md).

## Architecture

```
ghost_protocol/
├── backend/            FastAPI, scope, LLM, jobs, 18 routers, 15 modules
├── frontend/           Vanilla HTML/CSS/ES modules, 23 tabs
├── tools/              Standalone scanner CLIs (fuzzer, port, sqli, xss, prompt-injection)
├── scope/              Example scope + loaded scope
├── reports/            Findings, marks, audit logs, snapshots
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

Point Codex or Claude Desktop at `scripts/mcp_stdio.sh`. Config examples in `scripts/*.example.json`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Note the explicit non-goals: no working exploits, no payload generators, no post-exploitation modules.

## Security

Issues in Ghost Protocol itself: see [SECURITY.md](SECURITY.md). Issues in a target you test with it: use the target's own disclosure channel.

## License

Apache 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
