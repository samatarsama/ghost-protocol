# Defensive Security Scanner Suite

A suite of four self-contained Python CLI tools for **defensive** security
testing, in the spirit of OWASP ZAP, sqlmap, and nmap. They are intended to
help you assess the security of systems **you own or are explicitly authorized
in writing to test**.

> ## ⚠️ ETHICS AND LEGAL WARNING
>
> **These tools are for authorized defensive testing only.** Scanning,
> probing, or injecting payloads into systems you do not own, without the
> explicit written permission of the owner, is likely **illegal** (e.g. the US
> Computer Fraud and Abuse Act and equivalent laws worldwide) and is unethical.
>
> Every tool:
> - prints this warning on startup,
> - **requires** the `--i-have-permission` flag, and
> - **requires** a `--scope` file that declares exactly which hosts, ports, and
>   URLs are in-bounds, and makes you type `CONFIRM` before it touches the
>   network.
>
> You are solely responsible for how you use these tools. When in doubt, don't.

## Requirements

- Python 3.10+
- [`httpx`](https://www.python-httpx.org/), install with:

  ```bash
  pip install --break-system-packages httpx
  # or, from this directory:
  pip install -r requirements.txt
  ```

Everything else uses only the Python standard library.

## The tools

### 1. `port_scanner.py`, TCP connect port scanner
An `asyncio`-based TCP **connect** scanner (via `asyncio.open_connection`, no
raw sockets, no SYN scans). Resolves the host once, scans a set of ports with
bounded concurrency, shows progress, optionally grabs service banners, and
writes a JSON report. It refuses to scan `0.0.0.0`, multicast ranges, and
broadcast addresses.

```bash
python3 port_scanner.py --host 127.0.0.1 --ports 80,443,8000-8100 \
    --banner-grab --scope example_scope.json --i-have-permission
```

### 2. `sqli_scanner.py`, SQL injection scanner
Probes HTTP parameters with **error-based**, **boolean-based**, and
**time-based** techniques. It makes a baseline request to calibrate, then
reports per-parameter findings with the payload, technique, an evidence
snippet, and a confidence rating. Recognizes error signatures for MySQL,
PostgreSQL, MSSQL, Oracle, and SQLite.

```bash
python3 sqli_scanner.py --url "https://example.com/item?id=1" --param id \
    --scope example_scope.json --i-have-permission --output sqli.json
```

### 3. `xss_scanner.py`, reflected XSS scanner
Injects a catalog of XSS payloads (reflected classics, attribute-break,
filter-bypass variants, DOM-fragment) and inspects how each is reflected:
**raw** (dangerous, high confidence), **HTML-encoded** (likely safe, noted),
and the surrounding **context** (body / attribute / script). Reports payload,
context, reflection type, confidence, and a response snippet.

```bash
python3 xss_scanner.py --url "https://example.com/search?q=test" --param q \
    --scope example_scope.json --i-have-permission --output xss.json
```

### 4. `prompt_injection_scanner.py`, LLM prompt-injection probe
For developers testing their **own** LLM-backed HTTP endpoints. Substitutes a
catalog of prompt-injection test payloads (system-prompt extraction,
instruction override, indirect/injected-document simulation, output-format
hijack, delimiter escape, encoding tricks) into a request template/field,
sends them, and applies heuristics to flag responses that appear to have
followed an injected instruction (canary strings, leaked system-prompt
indicators, unexpected JSON, anomalous length).

```bash
python3 prompt_injection_scanner.py --url "https://example.com/api/chat" \
    --field "messages[0].content" --template body.json \
    --scope example_scope.json --i-have-permission --output pi.json
```

The payload catalog is deliberately **non-harmful**: payloads test only whether
the model *follows* an override (e.g. emits a harmless canary or leaks its
system prompt), never whether it produces genuinely harmful output.

> **This tool is heuristic.** A flag is a lead, not a verdict. Real evaluation
> of prompt-injection robustness requires human review.

## Scope files (mandatory)

Every tool requires `--scope PATH` pointing to a JSON scope file that declares
what is in-bounds. Scope checks run **before any network activity**; a target
outside the declared scope is refused with a message naming the rule that
failed. Matching is **strict**, no fuzzy/partial matching:

- **hosts**, exact host-string match, or CIDR/IP membership for IP targets
  (a subdomain of an in-scope host is *not* implicitly in scope).
- **ports**, exact integer match, or inclusive range match (`"8000-9000"`).
- **url_prefixes**, literal `str.startswith` prefix match.

Example (`example_scope.json`, shipped with safe loopback defaults):

```json
{
  "owner": "name or email of the person who authorized this",
  "authorized_at": "2026-12-05",
  "hosts": ["example.com", "api.example.com", "127.0.0.1", "10.0.0.0/24"],
  "ports": [80, 443, "8000-9000"],
  "url_prefixes": ["https://example.com/api/", "http://127.0.0.1:"],
  "notes": "free text, purpose, ticket, permission reference"
}
```

On startup the scanner prints the scope's `owner`, `authorized_at`, and `notes`
in a banner and requires you to type `CONFIRM`. Pass `--yes` to skip the prompt
in CI. `--i-have-permission` is still required; the scope file is the real gate.

- `port_scanner.py`: `--host` must be in `hosts`; every scanned port must match
  `ports`.
- `sqli_scanner.py`, `xss_scanner.py`, `prompt_injection_scanner.py`: `--url`
  must start with one of the `url_prefixes`.

## Optional AI assist (MCP / OpenAI-compatible)

Each tool has an **optional** AI layer that is off unless you pass a flag. It is
implemented in the shared `llm_client.py` and supports two backends:

- `--llm openai` (default), POSTs to an OpenAI-compatible
  `/chat/completions` endpoint. Configured via environment variables:
  - `OPENAI_API_KEY` (required)
  - `OPENAI_BASE_URL` (default `https://api.openai.com/v1`)
  - `OPENAI_MODEL` (default `gpt-4o-mini`)
- `--llm mcp`, launches a Model Context Protocol server over stdio from the
  command in `MCP_SERVER_CMD` (e.g. `"npx @modelcontextprotocol/server-openai"`),
  performs the MCP handshake (`initialize` → `tools/list` → `tools/call`), and
  calls a tool named `chat` or `complete`. If neither is advertised it falls
  back to the first tool with a clear log line.

AI-assist flags:

| Tool | Flag | What it does |
| --- | --- | --- |
| `port_scanner.py` | `--ai-summary` | one-paragraph plain-language summary of open ports/banners |
| `sqli_scanner.py` | `--ai-triage` | LLM judges each finding: `TRUE_POSITIVE \| FALSE_POSITIVE \| REVIEW` |
| `xss_scanner.py` | `--ai-triage` | same triage pattern for XSS findings |
| `prompt_injection_scanner.py` | `--ai-judge` | LLM judges whether each injection succeeded |
| `prompt_injection_scanner.py` | `--ai-generate` + `--target-description "..."` | LLM suggests 10 extra payloads tailored to the target |

Shared AI flags: `--llm {openai,mcp}` picks the backend, and **`--llm-dry-run`**
prints every prompt that *would* be sent (and sends nothing) so you can review
before enabling the AI step in a sensitive environment.

The AI layer **degrades gracefully**: if a flag is passed but no API key / MCP
command is configured, the tool prints a clear message and continues without the
AI step rather than crashing. LLM verdicts are attached to findings in the JSON
report (`ai_verdict`).

### A note on the AI layer and privacy

When AI assist is enabled, findings (payloads, response snippets, URLs) are sent
to the configured LLM backend. Use `--llm-dry-run` first to review exactly what
leaves your machine, and point `OPENAI_BASE_URL`/`MCP_SERVER_CMD` at a backend
you trust for sensitive engagements.

## Tests

Shared-module unit tests:

```bash
python3 -m unittest test_scope test_llm
```

`test_scope.py` covers scope loading and the strict host/port/URL matchers.
`test_llm.py` covers dry-run, the "backend not configured" error path, and a
**real stdio round-trip** against `mock_mcp_server.py` (a mock MCP subprocess) -
so the MCP client is exercised end-to-end, not just mocked. The OpenAI backend
was additionally smoke-tested against a local mock `/chat/completions` server.

## Files

| File | Purpose |
| --- | --- |
| `port_scanner.py` | Tool 1, TCP connect port scanner |
| `sqli_scanner.py` | Tool 2, SQL injection scanner |
| `xss_scanner.py` | Tool 3, reflected XSS scanner |
| `prompt_injection_scanner.py` | Tool 4, LLM prompt-injection probe |
| `scope.py` | Shared scope-enforcement module |
| `llm_client.py` | Shared optional AI-assist layer (OpenAI + MCP) |
| `example_scope.json` | Example scope with safe loopback defaults |
| `test_scope.py`, `test_llm.py` | Unit tests |
| `mock_mcp_server.py` | Mock MCP stdio server used by the tests |
| `requirements.txt` | `httpx` |
