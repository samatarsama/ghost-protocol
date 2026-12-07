# Ghost Protocol - Visual Guide

![Ghost Protocol dashboard](screenshots/tab_dashboard.png)

> Scope-first recon and AI-assisted pentesting platform. Self-hosted. 23 tabs. 87 MCP tools. All targets refused unless explicitly in scope.

This guide walks through the product tab by tab, with a screenshot of every screen and an end-to-end workflow from loading a scope to producing a report. All screenshots below come from a live run against a local demo target, with a loaded scope, an active workspace, a draft engagement, and roughly forty findings across the scanners, the OWASP hunter, the module kit and the version detector.

## Table of contents

- [Installation and first boot](#installation-and-first-boot)
- [The scope model](#the-scope-model)
- [Workflow walkthrough](#workflow-walkthrough)
- [Tab-by-tab reference](#tab-by-tab-reference)
- [AI-assisted workflow](#ai-assisted-workflow)
- [Audit and compliance](#audit-and-compliance)
- [MCP integration for Codex / Claude Desktop](#mcp-integration-for-codex--claude-desktop)
- [Theme](#theme)

## Installation and first boot

Ghost Protocol runs on Python 3.10 or newer. There is no database dependency: storage is append-only JSONL plus one SQLite file for the search index.

```bash
git clone https://github.com/samatarsama/ghost-protocol.git
cd ghost-protocol
pip install -r requirements.txt
bash scripts/start.sh
```

The starter binds `127.0.0.1:8900` and keeps `NO_PROXY` set so loopback traffic never leaves the machine. Open `http://127.0.0.1:8900/` in a browser. On a fresh boot the top bar shows `scope: none` and `llm: none`; the next section fixes the first of those.

The first-run path is short:

1. Scope tab: load the example scope or paste your own JSON.
2. Workspaces tab: create a workspace for the engagement and activate it.
3. Engagements tab: create an engagement, by hand or with AI Compose.
4. Begin work: Recon, Dorks, Scanners, Modules, Repeater, Reports.

## The scope model

![Scope tab](screenshots/tab_scope.png)

Every network-touching operation in Ghost Protocol passes through one strict, literal scope check before a single packet leaves the machine. The Scope tab is where that boundary is defined. The left pane is a JSON editor with `Load example` and `Upload file`; the right pane shows what is currently loaded (owner, engagement, notes). A scope lists `hosts`, `ports` and `url_prefixes`, plus an `owner` and an `authorized_at` date.

The matching is literal on purpose. A subdomain of an authorized host is not automatically in scope, and a port that is not listed is refused. The `Test target against scope` box lets you paste a host, port or URL and see green (in scope) or red (out of scope) before you commit a scan to it.

The red `Scope bypass (engagement mode)` panel turns enforcement off for a bounded time, for live work where scope changes faster than you can edit the JSON. It requires a reason and an explicit confirmation, caps each activation at eight hours, and writes every activation to `reports/scope_overrides.jsonl`. The bypass is deliberately not exposed over MCP, so an AI client can never disable the safety boundary.

## Workflow walkthrough

A guided tour from loading a scope to producing a report.

### Step 1: Load scope

![Scope tab](screenshots/tab_scope.png)

Paste the engagement's authorization into the Scope JSON editor and click `Validate & load`. The top bar flips to `scope: loaded` and the owner appears in the header. Nothing else in the suite will act on a target until this is done.

### Step 2: Create a workspace and engagement

![Workspaces tab](screenshots/tab_workspaces.png)

![Engagements tab](screenshots/tab_engagements.png)

A workspace isolates one body of work from another: its own findings, assets and engagements. Create one on the Workspaces tab and activate it; the active workspace stamps new records and filters every list. Then open the Engagements tab and create an engagement with a category, dates and a set of measurable goals. Each goal has a kind (`recon`, `scan`, `finding_count` with a required count, or `manual`) and a progress bar that fills as linked jobs and findings arrive.

### Step 3: Passive reconnaissance

![Recon tab](screenshots/tab_recon.png)

![Dorks tab](screenshots/tab_dorks.png)

Start with the quiet sources. The Recon tab runs passive subdomain discovery and Shodan enrichment against in-scope domains. The Dorks tab is a curated catalog of 229 Google and Bing search queries across 26 categories; it only builds the query strings and search-engine URLs, so the actual search runs in your own browser and the suite fetches nothing.

### Step 4: Low-impact enumeration

![Versions tab](screenshots/tab_versions.png)

![OWASP tab](screenshots/tab_owasp.png)

![Modules tab](screenshots/tab_modules.png)

Next, fingerprint without attacking. The Versions tab detects what each component runs, maps it to CVEs, and grades the target from A to F by its worst CVSS score. The OWASP tab probes a single in-scope target across all ten OWASP Top 10 (2021) categories and pushes normalized findings to Reports. The Modules tab is a detection-oriented, Metasploit-style `use` / `set` / `run` kit: config-audit and vuln-check modules only, with no exploits, payloads or post-exploitation.

### Step 5: Crawl and index

![Search tab](screenshots/tab_search.png)

![AI Recon tab](screenshots/tab_ai_recon.png)

The Search tab drives a read-only crawler that stores a target's public surface in a SQLite FTS5 index and serves it back as searchable JSON, with per-page metadata, snapshots and change detection. AI Recon sits on top of the recon framework and helps plan and interpret that surface, still bounded by the loaded scope.

### Step 6: Active scanning

![Scanners tab](screenshots/tab_scanners.png)

![Repeater tab](screenshots/tab_repeater.png)

![Repeater with a response](screenshots/workflow_repeater_send.png)

Now the active work. The Scanners tab runs five standalone scanners (port, SQLi, XSS, prompt-injection and an HTTP fuzzer), each a subprocess run against a temporary scope file, whose findings are normalized and pushed to Reports. The Repeater is a Burp-style request builder: craft a request by hand, send it under scope enforcement, and read the full response. The response pane shows the status, timing, size, content type and an `in scope` badge, with Pretty, Raw, Headers and Redirect-chain views.

### Step 7: Triage and report

![Reports tab](screenshots/tab_reports.png)

![Selecting a finding to mark](screenshots/workflow_mark_finding.png)

![AI Deep Dive drawer](screenshots/workflow_deep_dive.png)

Findings land in the Reports tab, grouped by target and sorted by severity. Select a finding with its checkbox and the action bar offers `Mark selected` (flag it for deeper testing, with a notes and plan field) and `AI Deep Dive`. The Deep Dive drawer takes the selected findings and asks the LLM for prioritization, attack chains, follow-ups and likely false positives; it is analysis only, and nothing is marked or scanned until you act on it. Export the result as HTML, JSON or Markdown from the top of the tab.

## Tab-by-tab reference

Tabs are grouped the way the sidebar groups them.

### Functions

#### Dashboard

![Dashboard tab](screenshots/tab_dashboard.png)

The live overview, refreshed every few seconds: running, queued, done and errored job counts, a total findings tile, quick actions (start recon, open chat, load scope, view reports) and a recent-jobs table with target, status and progress. It is the first screen after boot and the fastest way to see what the suite is doing right now.

#### Chat

![Chat tab](screenshots/tab_chat.png)

A scope-aware chat assistant. It carries context chips describing the loaded scope and recent activity, so you can ask what to focus on next or how to interpret a finding without re-explaining the engagement. Replies stream when an LLM backend is configured; with no backend it returns a dry-run placeholder.

#### Engagements

![Engagements tab](screenshots/tab_engagements.png)

Named pentest and VDP efforts, each with a category, a lifecycle (draft, running, paused, completed, archived), a scope file and a list of measurable goals. Goals collect the job ids and finding ids that count toward them, and a progress bar tracks completion. Filter by status or category, search by name or tag, and start an engagement or hand it to the AI runner from the row.

#### Reports

![Reports tab](screenshots/tab_reports.png)

The findings store and triage surface. Findings are grouped by target and ranked by severity, with a checkbox column that feeds both the marking workflow and the AI Deep Dive. A `Marked for deeper testing` panel holds the items you have flagged, with editable notes. Export is HTML, JSON or Markdown.

#### AI Recon

![AI Recon tab](screenshots/tab_ai_recon.png)

An AI-assisted view over the recon framework: it helps compose a recon plan and read back what the crawler and passive sources found, under the same scope boundary as every other operation.

#### AI Runner

![AI Runner tab](screenshots/tab_ai_runner.png)

The autonomous engagement driver. It takes an engagement's goals and loaded scope, composes a plan with the LLM, and runs the recon framework step by step, validating each proposed tool call against a hard whitelist and enforcing scope before every target-bound call. See the AI-assisted workflow section for its four safety modes.

### Recon and attack

#### Scope

![Scope tab](screenshots/tab_scope.png)

Defines and validates the engagement boundary: a JSON editor, a currently-loaded summary, a target checker, and the audited time-boxed bypass. Covered in full in [The scope model](#the-scope-model).

#### Recon

![Recon tab](screenshots/tab_recon.png)

Passive reconnaissance: subdomain discovery and Shodan enrichment, chained by an orchestrator, run only against domains in the loaded scope. Results feed the asset inventory and the search index.

#### Search

![Search tab](screenshots/tab_search.png)

The read-only crawler and its search engine. Crawl an in-scope seed, then query the SQLite FTS5 index by keyword, host, category or status code, inspect per-page metadata and links, and compare snapshots to detect changes over time.

#### Dorks

![Dorks tab](screenshots/tab_dorks.png)

A curated catalog of Google and Bing dorks across many categories. It builds query strings and search-engine URLs for you to open in your own browser; the suite itself never fetches a search engine, which keeps recon passive and off the suite's own network footprint.

#### Scanners

![Scanners tab](screenshots/tab_scanners.png)

Five standalone scanners: TCP port scan, SQL injection, reflected XSS, prompt injection and an HTTP fuzzer. Each runs as an isolated subprocess against a temporary scope file; its JSON output is normalized into findings and pushed to Reports. Every run is scope-checked and logged.

#### Repeater

![Repeater tab](screenshots/tab_repeater.png)

A Burp-Repeater-style panel: build an HTTP request by hand, send it under scope enforcement, and inspect the full response (Pretty, Raw, Headers, Redirect chain). Save, replay, tweak and re-send requests, import and export curl, pull requests back out of the Traffic audit log, and diff two sends.

#### OWASP

![OWASP tab](screenshots/tab_owasp.png)

An integrated hunter that probes a single in-scope target across every OWASP Top 10 (2021) category, A01 through A10, and pushes normalized findings with CWE references and remediation hints into Reports.

#### Modules

![Modules tab](screenshots/tab_modules.png)

The detection-oriented module kit, a Metasploit-style `use` / `set` / `run` workflow restricted to safe detection and configuration auditing. It refuses to load anything declared as an exploit, payload, post-exploitation or credential brute-force module. Run modules singly or in a batch.

#### Versions

![Versions tab](screenshots/tab_versions.png)

The version detector and CVE mapper. It fingerprints a target's components, maps each versioned component to known CVEs, and grades the target from A to F by its worst CVSS score, turning each mapping into a finding.

### Platform

#### Workspaces

![Workspaces tab](screenshots/tab_workspaces.png)

Multi-engagement isolation. Each workspace has its own color, tags and scoped record counts (findings, assets, engagements). Activating a workspace stamps new records and filters every list, and can load the workspace's own scope file.

#### Assets

![Assets tab](screenshots/tab_assets.png)

A unified inventory of hosts, URLs, components and other assets, importable from findings and crawl results. Filter by kind, source or tag, view per-asset detail, and see the asset graph that links them.

#### Notifications

![Notifications tab](screenshots/tab_notifications.png)

A feed of events (findings discovered, jobs finished, manual notices), delivered live over Server-Sent Events. Filter unread, mark items read, and scope the feed to a workspace.

#### Skills

![Skills tab](screenshots/tab_skills.png)

A catalog of reusable recon and testing playbooks the suite ships with, for driving common tasks consistently.

### Audit and system

#### Traffic

![Traffic tab](screenshots/tab_traffic.png)

Every HTTP request the suite's instrumented clients send, with time, source, method, URL, status, duration, size and a scope badge. Filter by source, status, URL fragment or time range, see status-class counts (2xx, 3xx, 4xx, 5xx, failed), and export JSONL or CSV.

#### Commands

![Commands tab](screenshots/tab_commands.png)

The tool-invocation log: every scanner, module and tool call the suite ran, with its arguments and outcome, so an engagement can be reconstructed after the fact.

#### LLM Records

![LLM Records tab](screenshots/tab_llm_records.png)

Every LLM call the suite made, prompt and response, with secret redaction applied before storage. This is what makes AI-assisted steps reviewable.

#### Settings

![Settings tab](screenshots/tab_settings.png)

Suite configuration: LLM backend and model, and other operator preferences. Local-first by default, with no cloud, billing or telemetry.

## AI-assisted workflow

![AI Runner tab](screenshots/tab_ai_runner.png)

Ghost Protocol's AI help comes in three forms: the scope-aware Chat assistant, the AI Deep Dive in Reports, and the autonomous AI Runner. The runner is the most powerful, so it ships with four safety modes that trade autonomy for oversight:

- `plan_only`: the LLM composes a plan and stops. Nothing runs.
- `approve_each`: the runner proposes one structured tool call at a time and waits for your approval before each.
- `autonomous_with_marks`: the runner proceeds on its own for low-impact steps but pauses on anything that would mark a finding or needs judgement.
- `autonomous`: the runner proceeds without pausing, still inside the hard tool whitelist and the loaded scope.

In every mode the runner validates each proposed call against a fixed whitelist and enforces scope before any target-bound request. Destructive steps require per-step approval unless you explicitly opt into an autonomous mode, and the scope bypass is never available to the AI.

![AI Deep Dive drawer](screenshots/workflow_deep_dive.png)

The AI Deep Dive, reached from the Reports action bar, is analysis only. It takes the findings you selected and returns prioritization, attack chains, follow-up ideas, mark candidates and likely false positives. It never marks or scans on its own; you apply its suggestions by hand.

## Audit and compliance

![Traffic tab](screenshots/tab_traffic.png)

![Commands tab](screenshots/tab_commands.png)

![LLM Records tab](screenshots/tab_llm_records.png)

Three append-only streams make everything the suite does reviewable after the fact: Traffic records every HTTP request, Commands records every tool invocation, and LLM Records records every model call. Secrets are redacted by pattern matching before anything is written. Each stream exports for archival, so an engagement's full activity trail can be handed to a client or a reviewer.

## MCP integration for Codex / Claude Desktop

Ghost Protocol ships a Model Context Protocol server that exposes 87 tools, so Codex, Claude Desktop or any MCP client can drive the suite end to end under the same scope boundaries that bind a human user. Point the client at the stdio launcher `scripts/mcp_stdio.sh`:

- Codex: see `scripts/codex_mcp_config.example.json`
- Claude Desktop: see `scripts/claude_desktop_mcp_config.example.json`

Both set `RECON_SUITE_URL` to `http://127.0.0.1:8900` and keep `NO_PROXY` on loopback. The exposed tools cover the same categories as the tabs: scope and workspaces, recon and dorks, the scanners and the OWASP hunter, the module kit, versions, the repeater, search, assets, engagements, reports and the audit streams. The one thing deliberately left out is the scope bypass, so an AI client can read and act within scope but can never turn the boundary off.

## Theme

![Light theme dashboard](screenshots/workflow_light_theme.png)

Ghost Protocol ships a dark theme by default and a light theme, toggled from the sun/moon control in the top bar. The choice is persisted in `localStorage` under `gp-theme`, so it survives a reload; with no stored choice the suite follows the operating system preference.
