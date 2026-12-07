#!/usr/bin/env python3
"""Defensive reflected cross-site-scripting (XSS) scanner.

Injects a catalog of XSS payloads into HTTP request parameters and inspects how
each is reflected in the response: raw (dangerous), HTML-encoded (likely safe),
and the surrounding context (body / attribute / script). Findings are reported
with a confidence rating.

This is a defensive security testing tool. Use it only against applications you
own or are explicitly authorized in writing to assess.
"""

from __future__ import annotations

import argparse
import html
import json
import sys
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
 xss_scanner.py  --  Defensive reflected XSS scanner
------------------------------------------------------------
 FOR AUTHORIZED USE ONLY. Test only applications you own or
 have EXPLICIT WRITTEN PERMISSION to assess. Unauthorized
 testing may be illegal and unethical.
============================================================
"""

# Unique marker lets us locate reflections unambiguously in the response.
MARKER = "xSsPrObE9271"

# Catalog of payloads. {M} is replaced by the per-request marker.
PAYLOADS: list[tuple[str, str]] = [
    # (label, payload-template)
    ("reflected-script", "<script>alert({M})</script>"),
    ("break-out-script", '"><script>alert({M})</script>'),
    ("js-string-break", "';alert({M});//"),
    ("img-onerror", "<img src=x onerror=alert({M})>"),
    ("svg-onload", "<svg onload=alert({M})>"),
    ("javascript-uri", "javascript:alert({M})"),
    ("attr-break-onmouseover", '" onmouseover="alert({M})'),
    ("attr-break-onfocus", "' autofocus onfocus='alert({M})"),
    ("mixedcase-script", "<ScRiPt>alert({M})</ScRiPt>"),
    ("html-entities", "&lt;script&gt;alert({M})&lt;/script&gt;"),
    ("unicode-escape", "\\u003cscript\\u003ealert({M})\\u003c/script\\u003e"),
    ("script-src", "<SCRIPT SRC=//x.ss/{M}>"),
    ("dom-fragment", "#<script>alert({M})</script>"),
]


@dataclass
class Finding:
    """A single XSS reflection finding."""

    param: str
    label: str
    payload: str
    context: str  # "body" | "attribute" | "script" | "encoded"
    reflection: str  # "raw" | "html-encoded"
    confidence: str  # "low" | "medium" | "high"
    snippet: str
    ai_verdict: str | None = None

    def to_dict(self) -> dict:
        """Serialize to a JSON-friendly dict."""
        return {
            "param": self.param,
            "label": self.label,
            "payload": self.payload,
            "context": self.context,
            "reflection": self.reflection,
            "confidence": self.confidence,
            "snippet": self.snippet,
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
        params.setdefault(p, "test")
    return params


def _send(
    client: httpx.Client, method: str, url: str, params: dict[str, str]
) -> str:
    """Send one request and return the response body text."""
    if method == "GET":
        resp = client.get(url, params=params)
    else:
        resp = client.post(url, data=params)
    return resp.text


def classify_context(body: str, needle: str) -> str:
    """Crudely classify the context of the first ``needle`` reflection.

    Returns "script", "attribute", or "body".
    """
    idx = body.find(needle)
    if idx == -1:
        return "body"
    window = body[max(0, idx - 120) : idx]
    low = window.lower()
    # Inside a <script> block?
    if low.rfind("<script") > low.rfind("</script>"):
        return "script"
    # Inside an unterminated tag/attribute? (an opening '<' with no closing '>')
    if "<" in window and window.rfind("<") > window.rfind(">"):
        return "attribute"
    return "body"


def scan_param(
    client: httpx.Client,
    method: str,
    url: str,
    base: dict[str, str],
    param: str,
) -> list[Finding]:
    """Inject each payload into ``param`` and analyze reflection."""
    findings: list[Finding] = []
    for label, template in PAYLOADS:
        payload = template.replace("{M}", MARKER)
        mutated = dict(base)
        mutated[param] = payload
        try:
            body = _send(client, method, url, mutated)
        except httpx.HTTPError as exc:
            print(f"    [!] request error ({param}/{label}): {exc}", file=sys.stderr)
            continue

        if MARKER not in body:
            continue  # payload not reflected at all

        raw_reflected = payload in body
        encoded_reflected = html.escape(payload, quote=True) in body or (
            html.escape(payload) in body
        )

        # Find a snippet around the marker for evidence.
        idx = body.find(MARKER)
        snippet = body[max(0, idx - 40) : idx + 40].replace("\n", " ")

        if raw_reflected:
            context = classify_context(body, payload)
            # Raw reflection of an active payload is high confidence, except
            # a plain javascript: URI which needs a sink to fire.
            confidence = "high"
            if label == "javascript-uri":
                confidence = "medium"
            findings.append(
                Finding(
                    param=param,
                    label=label,
                    payload=payload,
                    context=context,
                    reflection="raw",
                    confidence=confidence,
                    snippet=snippet,
                )
            )
        elif encoded_reflected:
            # Encoded reflection is likely safe but worth noting.
            findings.append(
                Finding(
                    param=param,
                    label=label,
                    payload=payload,
                    context="encoded",
                    reflection="html-encoded",
                    confidence="low",
                    snippet=snippet,
                )
            )
        else:
            # Marker present but payload mutated: partial/filtered reflection.
            findings.append(
                Finding(
                    param=param,
                    label=label,
                    payload=payload,
                    context=classify_context(body, MARKER),
                    reflection="raw",
                    confidence="low",
                    snippet=snippet,
                )
            )
    return findings


TRIAGE_SYSTEM = (
    "You are a security analyst. Given an HTTP request/response summary for a "
    "suspected reflected XSS, judge whether it is a true-positive XSS, a false "
    "positive, or needs manual review. Reply in one line: TRUE_POSITIVE | "
    "FALSE_POSITIVE | REVIEW, followed by one sentence of reasoning."
)


def ai_triage(report: ScanReport) -> None:
    """Attach an LLM verdict to each finding in ``report``."""
    for f in report.findings:
        user = (
            f"URL: {report.url}\nMethod: {report.method}\n"
            f"Parameter: {f.param}\nPayload: {f.payload}\n"
            f"Reflection: {f.reflection} in {f.context} context\n"
            f"Response snippet: {f.snippet}\n"
            f"Scanner confidence: {f.confidence}"
        )
        try:
            f.ai_verdict = llm_client.ask_llm_sync(TRIAGE_SYSTEM, user, max_tokens=120)
        except llm_client.LLMUnavailable as exc:
            print(f"[AI triage skipped for {f.param}] {exc}", file=sys.stderr)
            return


def build_parser() -> argparse.ArgumentParser:
    """Construct the argument parser."""
    p = argparse.ArgumentParser(
        description="Defensive reflected XSS scanner.",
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
        "--yes", action="store_true", help="Skip the interactive CONFIRM prompt (CI)."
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
    report = ScanReport(url=args.url, method=args.method, params_tested=list(args.param))

    try:
        with httpx.Client(
            timeout=args.timeout, cookies=cookies, follow_redirects=True
        ) as client:
            for param in args.param:
                print(f"  [*] testing parameter: {param}", file=sys.stderr)
                report.findings.extend(
                    scan_param(client, args.method, args.url, base, param)
                )
    except KeyboardInterrupt:
        print("\nInterrupted by user. Exiting.", file=sys.stderr)
        return 130

    if report.findings and (args.ai_triage or args.llm_dry_run):
        llm_client.configure_llm(args.llm, dry_run=args.llm_dry_run)
        ai_triage(report)

    # Report.
    print()
    if not report.findings:
        print("No reflections of test payloads found.")
    else:
        print(f"Found {len(report.findings)} reflection(s):")
        print("-" * 70)
        for f in report.findings:
            print(
                f"  param={f.param}  {f.label}  reflection={f.reflection}  "
                f"context={f.context}  confidence={f.confidence}"
            )
            print(f"    payload : {f.payload}")
            print(f"    snippet : ...{f.snippet}...")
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
