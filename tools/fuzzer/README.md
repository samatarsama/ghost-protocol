# HTTP Endpoint Fuzzer

A self-contained, general-purpose HTTP endpoint fuzzer. It sends a rich catalog
of malformed and malicious payloads (injection strings, boundary values, type
confusion, encoding tricks, XSS, SSRF, path traversal, and more) at a target
endpoint and analyzes the responses for anomalies.

> **Permission notice:** Only run this tool against endpoints you own or have
> explicit, written permission to test. Fuzzing can disrupt services and may be
> illegal against systems you do not control.

## Install

Requires Python 3.9+ and `httpx`:

```bash
pip install --break-system-packages httpx
```

## Usage

```bash
python3 fuzzer.py --url https://example.com/api/search --param q --param page
```

Fuzz a JSON POST body, with headers and more iterations:

```bash
python3 fuzzer.py \
  --url https://example.com/api/users \
  --method POST \
  --body-type json \
  --param username --param email \
  --header "Authorization: Bearer TOKEN" \
  --iterations 200 \
  --concurrency 20 \
  --output report.json \
  --verbose
```

Fuzz header values too:

```bash
python3 fuzzer.py --url https://example.com/ \
  --header "X-Api-Key: abc" --fuzz-headers --param id
```

### Key options

| Flag | Default | Description |
|------|---------|-------------|
| `--url` | (required) | Target endpoint URL |
| `--method` | `GET` | GET, POST, PUT, DELETE, PATCH |
| `--param` |, | Parameter name to fuzz (repeatable) |
| `--header` |, | `Name: Value` header (repeatable) |
| `--fuzz-headers` | off | Also fuzz the supplied header values |
| `--body-type` | `json` | `json`, `form`, or `raw` body placement |
| `--iterations` | `100` | Fuzz requests per parameter |
| `--concurrency` | `10` | Concurrent requests |
| `--timeout` | `10` | Per-request timeout (seconds) |
| `--output` | `report.json` | JSON report path |
| `--verbose` / `-v` | off | Per-request logging |

## How it works

1. **Baseline**, one un-fuzzed request establishes the normal status code,
   response time, and content-type.
2. **Fuzz**, for each parameter, a pool of payloads (drawn from the catalog in
   `payloads.py`, topped up with random data when `--iterations` exceeds the
   catalog size) is sent one at a time via an async engine bounded by a
   semaphore.
3. **Analyze**, each response is flagged for: 5xx errors, unexpected status
   codes, slow responses (>3x baseline/median), leaked stack traces or DB
   errors, content-type changes, payload reflection, and request exceptions.
4. **Report**, a human-readable summary prints to stdout and a complete JSON
   report (every request) is written to `--output`.

## Extending the payload catalog

Payloads live in `payloads.py`, grouped by category in `PAYLOAD_CATEGORIES`.
Add an entry (or a new category list) and the engine picks it up automatically.

## Files

- `fuzzer.py`, the CLI tool and async request/analysis engine.
- `payloads.py`, the extensible payload catalog + random generators.
- `README.md`, this file.
