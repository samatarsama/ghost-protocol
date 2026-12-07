#!/usr/bin/env python3
"""General-purpose automatic HTTP endpoint fuzzer.

A self-contained CLI tool that throws a rich catalog of malformed and malicious
payloads at a target HTTP endpoint, then analyzes the responses for anomalies
(server errors, stack traces, reflection, timing outliers, etc.).

Only run this against endpoints you own or have explicit permission to test.

Dependencies: Python standard library + ``httpx``.
    pip install --break-system-packages httpx
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import signal
import statistics
import sys
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional, Tuple

try:
    import httpx
except ImportError:  # pragma: no cover - import guard
    sys.stderr.write(
        "error: httpx is required. Install it with:\n"
        "    pip install --break-system-packages httpx\n"
    )
    sys.exit(1)

# payloads.py lives alongside this file.
import payloads as payload_catalog

# ---------------------------------------------------------------------------
# Constants for anomaly detection
# ---------------------------------------------------------------------------
SNIPPET_LEN = 500
SLOW_FACTOR = 3.0  # response time > SLOW_FACTOR * baseline median => slow anomaly

# Regexes that indicate a leaked stack trace or database error in a response.
STACK_TRACE_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("python_traceback", re.compile(r"Traceback \(most recent call last\)")),
    ("generic_exception", re.compile(r"\bException\b")),
    ("java_stack", re.compile(r"\bat (?:java|org|com|jakarta|javax)\.")),
    ("go_panic", re.compile(r"panic:")),
    ("dotnet_stack", re.compile(r"\bat [A-Z][\w.]+\.[A-Z]\w+\(")),
    ("sql_syntax", re.compile(r"SQL syntax", re.IGNORECASE)),
    ("oracle_error", re.compile(r"ORA-\d{5}")),
    ("mysql_error", re.compile(r"\bmysql_\w+|You have an error in your SQL", re.IGNORECASE)),
    ("postgres_error", re.compile(r"\bpostgres|PG::\w+Error|pg_query", re.IGNORECASE)),
    ("mssql_error", re.compile(r"Microsoft OLE DB Provider|Unclosed quotation mark")),
    ("php_warning", re.compile(r"<b>(?:Warning|Fatal error|Notice)</b>")),
    ("node_stack", re.compile(r"\bat \w+ \(.*?\.js:\d+:\d+\)")),
]

# Anomaly type labels (used for grouping in the summary).
ANOMALY_5XX = "server_error_5xx"
ANOMALY_STATUS = "unexpected_status"
ANOMALY_SLOW = "slow_response"
ANOMALY_STACK = "stack_trace_leak"
ANOMALY_CONTENT_TYPE = "content_type_change"
ANOMALY_REFLECTION = "payload_reflection"
ANOMALY_EXCEPTION = "request_exception"


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------
@dataclass
class RequestResult:
    """The outcome of a single fuzz request."""

    index: int
    parameter: str
    category: str
    payload_repr: str
    location: str  # "query", "body", or "header"
    status: Optional[int] = None
    elapsed: Optional[float] = None  # seconds
    response_length: Optional[int] = None
    content_type: Optional[str] = None
    snippet: str = ""
    exception: Optional[str] = None
    anomalies: List[str] = field(default_factory=list)

    @property
    def suspicion_score(self) -> int:
        """A rough score used to rank the most interesting results."""
        weights = {
            ANOMALY_STACK: 5,
            ANOMALY_5XX: 4,
            ANOMALY_REFLECTION: 3,
            ANOMALY_EXCEPTION: 3,
            ANOMALY_CONTENT_TYPE: 2,
            ANOMALY_STATUS: 2,
            ANOMALY_SLOW: 1,
        }
        return sum(weights.get(a, 1) for a in self.anomalies)


@dataclass
class Baseline:
    """Normal behavior captured from an un-fuzzed request."""

    status: Optional[int] = None
    elapsed: Optional[float] = None
    content_type: Optional[str] = None
    response_length: Optional[int] = None
    exception: Optional[str] = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def parse_header(raw: str) -> Tuple[str, str]:
    """Parse a ``Name: Value`` header string."""
    if ":" not in raw:
        raise argparse.ArgumentTypeError(
            f"invalid header {raw!r}; expected format 'Name: Value'"
        )
    name, _, value = raw.partition(":")
    return name.strip(), value.strip()


def payload_to_str(payload: Any) -> str:
    """Coerce an arbitrary payload value to a string for query/form/header use."""
    if isinstance(payload, str):
        return payload
    if payload is None:
        return "null"
    if isinstance(payload, bool):
        return "true" if payload else "false"
    if isinstance(payload, (int, float)):
        return repr(payload)
    # lists / dicts -> JSON text
    try:
        return json.dumps(payload)
    except (TypeError, ValueError):
        return str(payload)


def short_repr(payload: Any, limit: int = 120) -> str:
    """A compact, truncated representation of a payload for reports."""
    text = payload_to_str(payload)
    text = text.replace("\n", "\\n").replace("\r", "\\r").replace("\x00", "\\x00")
    if len(text) > limit:
        return text[:limit] + f"...<{len(text)} chars>"
    return text


def detect_stack_traces(body: str) -> List[str]:
    """Return labels for any stack-trace / DB-error patterns found in ``body``."""
    found: List[str] = []
    for label, pattern in STACK_TRACE_PATTERNS:
        if pattern.search(body):
            found.append(label)
    return found


# ---------------------------------------------------------------------------
# The fuzzer engine
# ---------------------------------------------------------------------------
class Fuzzer:
    """Drives baseline capture, fuzz request dispatch and anomaly detection."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.headers: Dict[str, str] = dict(args.header or [])
        self.method: str = args.method.upper()
        self.results: List[RequestResult] = []
        self.baseline = Baseline()
        self._result_counter = 0
        self._interrupted = False

    # -- request construction ------------------------------------------------
    def _build_request_kwargs(
        self, param: Optional[str], payload: Any
    ) -> Tuple[Dict[str, Any], str]:
        """Build httpx request kwargs for a given fuzzed parameter.

        Returns the kwargs dict and the location ("query", "body" or "header")
        the payload was injected into. When ``param`` is ``None`` no payload is
        injected (used for the baseline request).
        """
        headers = dict(self.headers)
        params: Dict[str, Any] = {}
        location = "query"

        kwargs: Dict[str, Any] = {"headers": headers}

        body_method = self.method in {"POST", "PUT", "PATCH"}

        if param is not None and self.args.fuzz_headers and param in headers:
            # Fuzz a header value.
            headers[param] = payload_to_str(payload)
            location = "header"
        elif body_method:
            # Put the fuzzed parameter into the body.
            location = "body"
            body_params: Dict[str, Any] = {}
            if param is not None:
                body_params[param] = payload
            if self.args.body_type == "json":
                kwargs["json"] = body_params
            elif self.args.body_type == "form":
                # form bodies must be strings
                kwargs["data"] = {k: payload_to_str(v) for k, v in body_params.items()}
            else:  # raw
                kwargs["content"] = payload_to_str(payload) if param is not None else b""
                headers.setdefault("Content-Type", "application/octet-stream")
        else:
            # GET/DELETE style: inject into the query string.
            location = "query"
            if param is not None:
                params[param] = payload_to_str(payload)
            kwargs["params"] = params

        return kwargs, location

    # -- baseline ------------------------------------------------------------
    async def capture_baseline(self, client: httpx.AsyncClient) -> None:
        """Make one un-fuzzed request to learn what 'normal' looks like."""
        kwargs, _ = self._build_request_kwargs(None, None)
        start = time.perf_counter()
        try:
            resp = await client.request(self.method, self.args.url, **kwargs)
            elapsed = time.perf_counter() - start
            self.baseline = Baseline(
                status=resp.status_code,
                elapsed=elapsed,
                content_type=resp.headers.get("content-type", ""),
                response_length=len(resp.content),
            )
            if self.args.verbose:
                print(
                    f"[baseline] status={resp.status_code} "
                    f"elapsed={elapsed:.3f}s len={len(resp.content)} "
                    f"content-type={self.baseline.content_type!r}"
                )
        except Exception as exc:  # noqa: BLE001 - report any failure
            self.baseline = Baseline(exception=f"{type(exc).__name__}: {exc}")
            if self.args.verbose:
                print(f"[baseline] exception: {self.baseline.exception}")

    # -- single fuzz request -------------------------------------------------
    async def _dispatch(
        self,
        client: httpx.AsyncClient,
        param: str,
        category: str,
        payload: Any,
    ) -> RequestResult:
        """Send one fuzz request and build its (not-yet-analyzed) result."""
        self._result_counter += 1
        index = self._result_counter
        kwargs, location = self._build_request_kwargs(param, payload)

        result = RequestResult(
            index=index,
            parameter=param,
            category=category,
            payload_repr=short_repr(payload),
            location=location,
        )

        start = time.perf_counter()
        try:
            resp = await client.request(self.method, self.args.url, **kwargs)
            result.elapsed = time.perf_counter() - start
            result.status = resp.status_code
            result.response_length = len(resp.content)
            result.content_type = resp.headers.get("content-type", "")
            # Decode defensively; responses may be binary or mis-labeled.
            text = resp.text if resp.encoding else resp.content.decode("utf-8", "replace")
            result.snippet = text[:SNIPPET_LEN]
            self._analyze(result, payload, text)
        except Exception as exc:  # noqa: BLE001
            result.elapsed = time.perf_counter() - start
            result.exception = f"{type(exc).__name__}: {exc}"
            result.anomalies.append(ANOMALY_EXCEPTION)

        if self.args.verbose:
            flag = f" !! {','.join(result.anomalies)}" if result.anomalies else ""
            print(
                f"[{index}] {param}={result.payload_repr[:40]!r} "
                f"-> status={result.status} elapsed="
                f"{result.elapsed:.3f}s{flag}"
            )
        return result

    # -- anomaly detection ---------------------------------------------------
    def _analyze(self, result: RequestResult, payload: Any, body: str) -> None:
        """Flag anomalies on a completed result by comparing to the baseline."""
        # 5xx server errors.
        if result.status is not None and 500 <= result.status < 600:
            result.anomalies.append(ANOMALY_5XX)

        # Unexpected status code relative to baseline.
        if (
            self.baseline.status is not None
            and result.status is not None
            and result.status != self.baseline.status
            and not (500 <= result.status < 600)  # already flagged above
        ):
            result.anomalies.append(ANOMALY_STATUS)

        # Slow response (timing analysis is finalized in a second pass too, but
        # we do a cheap check here against the single baseline sample).
        if (
            self.baseline.elapsed
            and result.elapsed is not None
            and result.elapsed > SLOW_FACTOR * self.baseline.elapsed
        ):
            result.anomalies.append(ANOMALY_SLOW)

        # Stack-trace / DB-error leakage.
        if detect_stack_traces(body):
            result.anomalies.append(ANOMALY_STACK)

        # Content-type change.
        base_ct = (self.baseline.content_type or "").split(";")[0].strip()
        this_ct = (result.content_type or "").split(";")[0].strip()
        if base_ct and this_ct and base_ct != this_ct:
            result.anomalies.append(ANOMALY_CONTENT_TYPE)

        # Reflection of the payload in the response body.
        payload_str = payload_to_str(payload)
        if (
            isinstance(payload_str, str)
            and len(payload_str) >= 4
            and payload_str in body
        ):
            result.anomalies.append(ANOMALY_REFLECTION)

    def _finalize_timing(self) -> None:
        """Second anomaly pass: flag timing outliers against the median of all
        successful fuzz responses (more robust than the single baseline sample).
        """
        times = [r.elapsed for r in self.results if r.elapsed is not None and r.exception is None]
        if len(times) < 3:
            return
        median = statistics.median(times)
        if median <= 0:
            return
        threshold = SLOW_FACTOR * median
        for r in self.results:
            if (
                r.elapsed is not None
                and r.elapsed > threshold
                and ANOMALY_SLOW not in r.anomalies
            ):
                r.anomalies.append(ANOMALY_SLOW)

    # -- orchestration -------------------------------------------------------
    async def run(self) -> None:
        """Capture the baseline and fan out all fuzz requests concurrently."""
        params: List[str] = self.args.param or []
        if self.args.fuzz_headers:
            # Header names become fuzzable "parameters" too.
            params = list(params) + [h for h in self.headers if h not in params]

        if not params:
            print(
                "warning: no --param (and no --fuzz-headers headers) supplied; "
                "only a baseline request will be made.",
                file=sys.stderr,
            )

        semaphore = asyncio.Semaphore(self.args.concurrency)
        limits = httpx.Limits(
            max_connections=max(self.args.concurrency * 2, 10),
            max_keepalive_connections=self.args.concurrency,
        )
        timeout = httpx.Timeout(self.args.timeout)

        async with httpx.AsyncClient(
            timeout=timeout, limits=limits, follow_redirects=True, verify=True
        ) as client:
            await self.capture_baseline(client)

            # Build the full task list: one payload at a time per parameter.
            async def guarded(param: str, category: str, payload: Any) -> None:
                if self._interrupted:
                    return
                async with semaphore:
                    if self._interrupted:
                        return
                    res = await self._dispatch(client, param, category, payload)
                    self.results.append(res)

            tasks = []
            for param in params:
                pool = payload_catalog.build_payload_pool(self.args.iterations)
                for category, payload in pool:
                    tasks.append(guarded(param, category, payload))

            total = len(tasks)
            print(
                f"Dispatching {total} fuzz requests across {len(params)} "
                f"parameter(s) at concurrency {self.args.concurrency}..."
            )
            await asyncio.gather(*tasks)

        self._finalize_timing()

    # -- reporting -----------------------------------------------------------
    def build_report(self) -> Dict[str, Any]:
        """Assemble the complete JSON-serializable report."""
        flagged = [r for r in self.results if r.anomalies]
        anomaly_counts: Dict[str, int] = {}
        for r in flagged:
            for a in r.anomalies:
                anomaly_counts[a] = anomaly_counts.get(a, 0) + 1

        return {
            "target": {
                "url": self.args.url,
                "method": self.method,
                "body_type": self.args.body_type,
                "parameters": self.args.param or [],
                "fuzz_headers": self.args.fuzz_headers,
            },
            "baseline": asdict(self.baseline),
            "summary": {
                "total_requests": len(self.results),
                "flagged_requests": len(flagged),
                "anomaly_counts": anomaly_counts,
                "interrupted": self._interrupted,
            },
            "results": [asdict(r) for r in self.results],
        }

    def print_summary(self, report: Dict[str, Any]) -> None:
        """Print a human-readable summary to stdout."""
        summary = report["summary"]
        base = report["baseline"]
        print("\n" + "=" * 70)
        print("FUZZING SUMMARY")
        print("=" * 70)
        print(f"Target        : {self.method} {self.args.url}")
        if base.get("exception"):
            print(f"Baseline      : FAILED ({base['exception']})")
        else:
            print(
                f"Baseline      : status={base.get('status')} "
                f"elapsed={base.get('elapsed'):.3f}s "
                f"content-type={base.get('content_type')!r}"
                if base.get("elapsed") is not None
                else f"Baseline      : status={base.get('status')}"
            )
        print(f"Total requests: {summary['total_requests']}")
        print(f"Flagged       : {summary['flagged_requests']}")
        if summary["interrupted"]:
            print("NOTE          : run was interrupted; results are partial.")

        if summary["anomaly_counts"]:
            print("\nAnomalies by type:")
            for atype, count in sorted(
                summary["anomaly_counts"].items(), key=lambda kv: -kv[1]
            ):
                print(f"  {atype:<22} {count}")
        else:
            print("\nNo anomalies detected.")

        # Top 10 most suspicious responses.
        suspicious = sorted(
            [r for r in self.results if r.anomalies],
            key=lambda r: r.suspicion_score,
            reverse=True,
        )[:10]
        if suspicious:
            print("\nTop suspicious responses:")
            print("-" * 70)
            for r in suspicious:
                print(
                    f"  #{r.index} [{r.location}] param={r.parameter!r} "
                    f"category={r.category}"
                )
                print(f"      payload : {r.payload_repr[:80]}")
                print(
                    f"      status  : {r.status}   "
                    f"elapsed: {r.elapsed:.3f}s   "
                    f"anomalies: {', '.join(r.anomalies)}"
                    if r.elapsed is not None
                    else f"      status  : {r.status}   "
                    f"anomalies: {', '.join(r.anomalies)}"
                )
                if r.exception:
                    print(f"      error   : {r.exception}")
        print("=" * 70)
        print(f"Full JSON report written to: {self.args.output}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fuzzer.py",
        description=(
            "General-purpose automatic HTTP endpoint fuzzer. "
            "Only run against endpoints you own or are permitted to test."
        ),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--url", required=True, help="Target endpoint URL.")
    parser.add_argument(
        "--method",
        default="GET",
        choices=["GET", "POST", "PUT", "DELETE", "PATCH", "get", "post", "put", "delete", "patch"],
        help="HTTP method to use.",
    )
    parser.add_argument(
        "--param",
        action="append",
        metavar="NAME",
        help="Name of a query/body parameter to fuzz (repeatable).",
    )
    parser.add_argument(
        "--header",
        action="append",
        type=parse_header,
        metavar="'Name: Value'",
        help="Header to include (repeatable), format 'Name: Value'.",
    )
    parser.add_argument(
        "--fuzz-headers",
        action="store_true",
        help="Also fuzz the values of the provided headers.",
    )
    parser.add_argument(
        "--body-type",
        default="json",
        choices=["json", "form", "raw"],
        help="How parameters are placed in POST/PUT/PATCH bodies.",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=100,
        help="Number of fuzz requests per parameter.",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=10,
        help="Number of concurrent requests.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Per-request timeout in seconds.",
    )
    parser.add_argument(
        "--output",
        default="report.json",
        help="Path for the JSON report.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Verbose per-request logging.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.iterations < 1:
        parser.error("--iterations must be >= 1")
    if args.concurrency < 1:
        parser.error("--concurrency must be >= 1")

    fuzzer = Fuzzer(args)

    # Graceful Ctrl-C: set a flag so in-flight tasks stop spawning new work,
    # then let the report be written with whatever was collected.
    def _handle_sigint(signum, frame):  # noqa: ANN001
        fuzzer._interrupted = True
        print("\n[interrupt] stopping... writing partial report.", file=sys.stderr)

    signal.signal(signal.SIGINT, _handle_sigint)

    try:
        asyncio.run(fuzzer.run())
    except KeyboardInterrupt:
        fuzzer._interrupted = True
        print("\n[interrupt] keyboard interrupt; writing partial report.", file=sys.stderr)

    report = fuzzer.build_report()

    try:
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, default=str)
    except OSError as exc:
        print(f"error: could not write report to {args.output}: {exc}", file=sys.stderr)
        return 1

    fuzzer.print_summary(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
