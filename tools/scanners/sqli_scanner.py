#!/usr/bin/env python3
"""Defensive SQL-injection scanner.

Probes HTTP request parameters for SQL-injection weaknesses using error-based,
boolean-based, and time-based techniques, then reports findings with evidence
and a confidence rating.

This is a defensive security testing tool. Use it only against applications you
own or are explicitly authorized in writing to assess.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from dataclasses import dataclass, field
from typing import Iterable

try:
    import httpx
except ImportError:  # pragma: no cover
    print("ERROR: httpx is required. Install with: pip install httpx", file=sys.stderr)
    raise SystemExit(1)

import llm_client
import scope as scope_mod

BANNER = r"""
============================================================
 sqli_scanner.py  --  Defensive SQL injection scanner
------------------------------------------------------------
 FOR AUTHORIZED USE ONLY. Test only applications you own or
 have EXPLICIT WRITTEN PERMISSION to assess. Unauthorized
 testing may be illegal and unethical.
============================================================
"""

# Error-based payloads (classic sqlmap-style probes).
ERROR_PAYLOADS: list[str] = [
    "'",
    '"',
    "')",
    '")',
    "';",
    "' OR '1'='1",
    "' OR 1=1--",
    "\" OR \"1\"=\"1",
    "' AND 1=CONVERT(int, @@version)--",
    "' AND extractvalue(1,concat(0x7e,version()))--",
    "')) OR 1=1--",
]

# Boolean-based pairs: (true-condition, false-condition).
BOOLEAN_PAYLOADS: list[tuple[str, str]] = [
    ("' AND 1=1--", "' AND 1=2--"),
    ("' AND '1'='1", "' AND '1'='2"),
    (" AND 1=1", " AND 1=2"),
]

# Time-based payloads keyed by DB family; {S} is replaced with sleep seconds.
TIME_PAYLOADS: list[str] = [
    "'; WAITFOR DELAY '0:0:{S}'--",
    "' OR SLEEP({S})--",
    "' OR SLEEP({S})#",
    "'; SELECT pg_sleep({S})--",
    "' AND SLEEP({S})--",
]

# SQL error signatures per DBMS. Each entry: (dbms, compiled regex).
ERROR_SIGNATURES: list[tuple[str, re.Pattern[str]]] = [
    ("MySQL", re.compile(r"You have an error in your SQL syntax", re.I)),
    ("MySQL", re.compile(r"check the manual that corresponds to your MySQL", re.I)),
    ("MySQL", re.compile(r"warning:\s+mysqli?", re.I)),
    ("PostgreSQL", re.compile(r"PG::SyntaxError", re.I)),
    ("PostgreSQL", re.compile(r"ERROR:\s+syntax error", re.I)),
    ("PostgreSQL", re.compile(r"unterminated quoted string", re.I)),
    ("MSSQL", re.compile(r"Microsoft SQL Server", re.I)),
    ("MSSQL", re.compile(r"\[Microsoft\]\[ODBC", re.I)),
    ("MSSQL", re.compile(r"Unclosed quotation mark", re.I)),
    ("Oracle", re.compile(r"ORA-\d{5}")),
    ("Oracle", re.compile(r"Oracle error", re.I)),
    ("SQLite", re.compile(r"SQLite/")),
    ("SQLite", re.compile(r"SQLite3::", re.I)),
    ("SQLite", re.compile(r"unrecognized token", re.I)),
]

SLEEP_SECONDS = 5
TIME_THRESHOLD = 4.0  # seconds; baseline + this => suspicious


@dataclass
class Finding:
    """A single SQL-injection finding."""

    param: str
    technique: str  # "error" | "boolean" | "time"
    payload: str
    evidence: str
    confidence: str  # "low" | "medium" | "high"
    dbms: str | None = None
    ai_verdict: str | None = None

    def to_dict(self) -> dict:
        """Serialize to a JSON-friendly dict."""
        return {
            "param": self.param,
            "technique": self.technique,
            "payload": self.payload,
            "evidence": self.evidence,
            "confidence": self.confidence,
            "dbms": self.dbms,
            "ai_verdict": self.ai_verdict,
        }


@dataclass
class ScanReport:
    """Aggregate scan report."""

    url: str
    method: str
    params_tested: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        """Serialize to a JSON-friendly dict."""
        return {
            "url": self.url,
            "method": self.method,
            "params_tested": self.params_tested,
            "findings": [f.to_dict() for f in self.findings],
        }


def match_sql_error(body: str) -> tuple[str, str] | None:
    """Return ``(dbms, matched_text)`` if a SQL error signature is present."""
    for dbms, pattern in ERROR_SIGNATURES:
        m = pattern.search(body)
        if m:
            return dbms, m.group(0)
    return None


def _parse_cookie(cookie: str | None) -> dict[str, str]:
    """Parse a ``k=v; k2=v2`` cookie header string into a dict."""
    jar: dict[str, str] = {}
    if not cookie:
        return jar
    for part in cookie.split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            jar[k.strip()] = v.strip()
    return jar


def _base_params(args: argparse.Namespace) -> dict[str, str]:
    """Build the baseline parameter dict from --data for POST bodies."""
    params: dict[str, str] = {}
    if args.data:
        for pair in args.data.split("&"):
            if "=" in pair:
                k, v = pair.split("=", 1)
                params[k] = v
    for p in args.param:
        params.setdefault(p, "1")
    return params


def _send(
    client: httpx.Client,
    method: str,
    url: str,
    params: dict[str, str],
) -> tuple[int, str, float]:
    """Send one request; return ``(status, body, elapsed_seconds)``."""
    start = time.monotonic()
    if method == "GET":
        resp = client.get(url, params=params)
    else:
        resp = client.post(url, data=params)
    elapsed = time.monotonic() - start
    return resp.status_code, resp.text, elapsed


def scan_param(
    client: httpx.Client,
    method: str,
    url: str,
    base: dict[str, str],
    param: str,
    baseline_body: str,
    baseline_len: int,
    baseline_time: float,
) -> list[Finding]:
    """Run all techniques against a single parameter."""
    findings: list[Finding] = []

    # --- Error-based ---------------------------------------------------
    for payload in ERROR_PAYLOADS:
        mutated = dict(base)
        mutated[param] = payload
        try:
            _, body, _ = _send(client, method, url, mutated)
        except httpx.HTTPError as exc:
            print(f"    [!] request error ({param}): {exc}", file=sys.stderr)
            continue
        hit = match_sql_error(body)
        if hit and not match_sql_error(baseline_body):
            dbms, matched = hit
            findings.append(
                Finding(
                    param=param,
                    technique="error",
                    payload=payload,
                    evidence=matched[:200],
                    confidence="high",
                    dbms=dbms,
                )
            )
            break  # one solid error-based hit per param is enough

    # --- Boolean-based -------------------------------------------------
    for true_p, false_p in BOOLEAN_PAYLOADS:
        try:
            t = dict(base)
            t[param] = base.get(param, "1") + true_p
            f = dict(base)
            f[param] = base.get(param, "1") + false_p
            _, tbody, _ = _send(client, method, url, t)
            _, fbody, _ = _send(client, method, url, f)
        except httpx.HTTPError as exc:
            print(f"    [!] request error ({param}): {exc}", file=sys.stderr)
            continue
        tlen, flen = len(tbody), len(fbody)
        # True page should resemble baseline; false page should differ.
        if tlen != flen and abs(tlen - flen) > max(20, int(0.02 * baseline_len)):
            close_to_baseline = abs(tlen - baseline_len) < abs(flen - baseline_len)
            conf = "medium" if close_to_baseline else "low"
            findings.append(
                Finding(
                    param=param,
                    technique="boolean",
                    payload=f"{true_p}  vs  {false_p}",
                    evidence=(
                        f"len(true)={tlen}, len(false)={flen}, "
                        f"baseline={baseline_len}"
                    ),
                    confidence=conf,
                )
            )
            break

    # --- Time-based ----------------------------------------------------
    for tmpl in TIME_PAYLOADS:
        payload = tmpl.replace("{S}", str(SLEEP_SECONDS))
        mutated = dict(base)
        mutated[param] = base.get(param, "1") + payload
        try:
            _, _, elapsed = _send(client, method, url, mutated)
        except httpx.ReadTimeout:
            # A timeout longer than the sleep is itself strong evidence.
            findings.append(
                Finding(
                    param=param,
                    technique="time",
                    payload=payload,
                    evidence=f"request timed out (>= client timeout); sleep={SLEEP_SECONDS}s",
                    confidence="medium",
                )
            )
            break
        except httpx.HTTPError as exc:
            print(f"    [!] request error ({param}): {exc}", file=sys.stderr)
            continue
        if elapsed >= baseline_time + TIME_THRESHOLD:
            findings.append(
                Finding(
                    param=param,
                    technique="time",
                    payload=payload,
                    evidence=(
                        f"elapsed={elapsed:.2f}s vs baseline={baseline_time:.2f}s "
                        f"(sleep={SLEEP_SECONDS}s)"
                    ),
                    confidence="high",
                )
            )
            break

    return findings


def build_parser() -> argparse.ArgumentParser:
    """Construct the argument parser."""
    p = argparse.ArgumentParser(
        description="Defensive SQL-injection scanner (error/boolean/time based).",
    )
    p.add_argument("--url", required=True, help="Target URL.")
    p.add_argument(
        "--method", choices=["GET", "POST"], default="GET", help="HTTP method."
    )
    p.add_argument(
        "--param",
        action="append",
        required=True,
        help="Parameter name to test (repeatable).",
    )
    p.add_argument("--data", help="Baseline request body for POST (k=v&k2=v2).")
    p.add_argument("--cookie", help="Cookie header value (k=v; k2=v2).")
    p.add_argument("--timeout", type=float, default=10.0, help="Timeout seconds (10).")
    p.add_argument("--output", help="Write JSON report to this path.")
    p.add_argument(
        "--scope",
        required=True,
        help="Path to JSON scope file authorizing URL prefixes (the real gate).",
    )
    p.add_argument(
        "--yes",
        action="store_true",
        help="Skip the interactive CONFIRM prompt (for CI).",
    )
    p.add_argument(
        "--ai-triage",
        action="store_true",
        help="Send each finding to an LLM to judge true/false positive (optional).",
    )
    p.add_argument(
        "--llm",
        choices=["openai", "mcp"],
        default="openai",
        help="LLM backend for AI assist (default: openai).",
    )
    p.add_argument(
        "--llm-dry-run",
        action="store_true",
        help="Print the prompt that would be sent to the LLM; send nothing.",
    )
    p.add_argument(
        "--i-have-permission",
        action="store_true",
        help="Required. Confirms you are authorized to test the target.",
    )
    return p


TRIAGE_SYSTEM = (
    "You are a security analyst. Given an HTTP request/response summary for a "
    "suspected SQL injection, judge whether it is a true-positive SQL "
    "injection, a false positive, or needs manual review. Reply in one line: "
    "TRUE_POSITIVE | FALSE_POSITIVE | REVIEW, followed by one sentence of "
    "reasoning."
)


def ai_triage(report: ScanReport) -> None:
    """Attach an LLM verdict to each finding in ``report``."""
    for f in report.findings:
        dbms = f" (dbms={f.dbms})" if f.dbms else ""
        user = (
            f"URL: {report.url}\nMethod: {report.method}\n"
            f"Parameter: {f.param}\nTechnique: {f.technique}{dbms}\n"
            f"Payload: {f.payload}\nEvidence from response: {f.evidence}\n"
            f"Scanner confidence: {f.confidence}"
        )
        try:
            f.ai_verdict = llm_client.ask_llm_sync(TRIAGE_SYSTEM, user, max_tokens=120)
        except llm_client.LLMUnavailable as exc:
            print(f"[AI triage skipped for {f.param}] {exc}", file=sys.stderr)
            return  # backend unavailable: stop trying for remaining findings


def main(argv: Iterable[str] | None = None) -> int:
    """Program entry point."""
    print(BANNER, file=sys.stderr)
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if not args.i_have_permission:
        print(
            "ERROR: You must pass --i-have-permission to run this tool.\n"
            "Only test applications you OWN or have EXPLICIT WRITTEN PERMISSION "
            "to assess. Unauthorized testing may be illegal.",
            file=sys.stderr,
        )
        return 2

    # --- Scope enforcement (BEFORE any network activity) ---------------
    try:
        scope = scope_mod.load_scope(args.scope)
    except scope_mod.ScopeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if not scope_mod.confirm_scope(scope, args.scope, args.yes):
        return 2
    if not scope_mod.check_url(scope, args.url):
        print(
            f"ERROR: URL {args.url!r} does not start with any scope "
            f"'url_prefixes'. Refusing to scan.",
            file=sys.stderr,
        )
        return 2

    base = _base_params(args)
    cookies = _parse_cookie(args.cookie)
    # Time-based tests need headroom above the sleep interval.
    client_timeout = max(args.timeout, SLEEP_SECONDS + 3)

    report = ScanReport(url=args.url, method=args.method, params_tested=list(args.param))

    try:
        with httpx.Client(
            timeout=client_timeout, cookies=cookies, follow_redirects=True
        ) as client:
            # Baseline calibration request.
            try:
                _, baseline_body, baseline_time = _send(
                    client, args.method, args.url, base
                )
            except httpx.HTTPError as exc:
                print(f"ERROR: baseline request failed: {exc}", file=sys.stderr)
                return 1
            baseline_len = len(baseline_body)
            print(
                f"Baseline: {baseline_len} bytes, {baseline_time:.2f}s",
                file=sys.stderr,
            )

            for param in args.param:
                print(f"  [*] testing parameter: {param}", file=sys.stderr)
                report.findings.extend(
                    scan_param(
                        client,
                        args.method,
                        args.url,
                        base,
                        param,
                        baseline_body,
                        baseline_len,
                        baseline_time,
                    )
                )
    except KeyboardInterrupt:
        print("\nInterrupted by user. Exiting.", file=sys.stderr)
        return 130

    # Optional AI triage.
    if report.findings and (args.ai_triage or args.llm_dry_run):
        llm_client.configure_llm(args.llm, dry_run=args.llm_dry_run)
        ai_triage(report)

    # Report.
    print()
    if not report.findings:
        print("No SQL-injection indicators found.")
    else:
        print(f"Found {len(report.findings)} indicator(s):")
        print("-" * 70)
        for f in report.findings:
            dbms = f" [{f.dbms}]" if f.dbms else ""
            print(f"  param={f.param}  technique={f.technique}  "
                  f"confidence={f.confidence}{dbms}")
            print(f"    payload : {f.payload}")
            print(f"    evidence: {f.evidence}")
            if f.ai_verdict:
                print(f"    AI      : {f.ai_verdict}")
            print("-" * 70)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                json.dump(report.to_dict(), fh, indent=2)
            print(f"JSON report written to {args.output}", file=sys.stderr)
        except OSError as exc:
            print(f"ERROR: could not write output: {exc}", file=sys.stderr)
            return 1

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrupted by user. Exiting.", file=sys.stderr)
        sys.exit(130)
