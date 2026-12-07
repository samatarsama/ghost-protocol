# Contributing to Ghost Protocol

Thanks for your interest. A few ground rules.

## What goes in

- Detection modules (modkit): new `vuln_check`, `config_audit`, `discovery`,
  `auxiliary` or `poc` modules that find or verify issues without weaponizing
  them.
- New dorks in the catalog, with Google + Bing variants and clear tagging.
- Fingerprints for the version scanner (new products in `fingerprints.json`,
  new CVEs in the fallback index).
- Fixes to the scanners, crawler, repeater, UI.
- Better documentation.
- Tests for anything above.

## What does NOT go in

- Working exploits, shellcode, payload generators, reverse shells,
  post-exploitation tooling. The framework refuses to load module kinds
  `exploit`, `payload`, `post_exploitation` or `credential_bruteforce` and
  this is intentional. For weaponization use Metasploit or a similar tool
  on your own terminal.
- Anything that weakens scope enforcement.
- Hardcoded secrets, personal data, real engagement scopes.

## Pull request checklist

- `python3 -m py_compile` passes on all changed files
- Unit tests pass for touched modules
- No new dependencies unless the PR explains why stdlib + existing packages
  will not do
- New modules follow the ALLOWED_KINDS taxonomy
- New API endpoints enforce scope via `require_in_scope` where they take a
  target
- New MCP tools go in `mcp_tools.py` with `requires_route` set
- Documentation updated (README or the per-module README)

## Code style

- Python: type hints where reasonable, docstrings on public functions, 100
  column soft limit.
- Frontend: vanilla JS, no new npm dependencies, ES modules, own CSS block
  per tab.
- Prefer pure stdlib + httpx; a new dependency needs a strong case.

## Reporting bugs

Open an issue with:
- What you did
- What you expected
- What happened
- Output / logs / screenshots
- Platform (OS, Python version)

## Reporting a security issue in Ghost Protocol itself

See SECURITY.md. Do not open a public issue for security problems in the
tool's own code.
