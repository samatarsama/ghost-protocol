#!/usr/bin/env python3
"""Defensive asyncio TCP connect port scanner.

A single-file CLI that performs TCP connect() scanning (via
``asyncio.open_connection``) against a single host you own or have explicit
written permission to test. No raw sockets and no SYN scans are used.

This is a defensive security testing tool. Use it only against systems you own
or are explicitly authorized in writing to assess.
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import socket
import sys
from dataclasses import dataclass, field
from typing import Iterable

import llm_client
import scope as scope_mod

BANNER = r"""
============================================================
 port_scanner.py  --  Defensive TCP connect port scanner
------------------------------------------------------------
 FOR AUTHORIZED USE ONLY. Scan only systems you own or have
 EXPLICIT WRITTEN PERMISSION to test. Unauthorized scanning
 may be illegal and unethical.
============================================================
"""


@dataclass
class PortResult:
    """Result of probing a single TCP port."""

    port: int
    state: str  # "open" | "closed" | "filtered"
    banner: str | None = None


@dataclass
class ScanReport:
    """Aggregate report for a scan run."""

    host: str
    resolved_ip: str
    ports_scanned: int
    open_ports: list[PortResult] = field(default_factory=list)

    def to_dict(self) -> dict:
        """Serialize the report to a JSON-friendly dict."""
        return {
            "host": self.host,
            "resolved_ip": self.resolved_ip,
            "ports_scanned": self.ports_scanned,
            "open_ports": [
                {"port": r.port, "state": r.state, "banner": r.banner}
                for r in self.open_ports
            ],
        }


def parse_ports(spec: str) -> list[int]:
    """Parse a port specification like ``80,443,8000-8100`` into a sorted list.

    Raises ``ValueError`` for malformed specs or out-of-range ports.
    """
    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            lo_s, hi_s = chunk.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if lo > hi:
                lo, hi = hi, lo
            for p in range(lo, hi + 1):
                ports.add(p)
        else:
            ports.add(int(chunk))
    if not ports:
        raise ValueError("no ports parsed from specification")
    for p in ports:
        if not (1 <= p <= 65535):
            raise ValueError(f"port out of range 1-65535: {p}")
    return sorted(ports)


def ensure_scannable(ip: str) -> None:
    """Refuse to scan dangerous/invalid targets.

    Rejects 0.0.0.0, multicast ranges, and broadcast addresses (including the
    limited broadcast 255.255.255.255 and the broadcast address of private
    networks). Raises ``ValueError`` when the target must not be scanned.
    """
    addr = ipaddress.ip_address(ip)

    if addr.is_multicast:
        raise ValueError(f"refusing to scan multicast address: {ip}")
    if addr.is_unspecified:  # 0.0.0.0 / ::
        raise ValueError(f"refusing to scan unspecified address: {ip}")
    if isinstance(addr, ipaddress.IPv4Address):
        if str(addr) == "255.255.255.255":
            raise ValueError("refusing to scan limited broadcast 255.255.255.255")
        # Refuse the broadcast address of any RFC 1918 private network.
        for net in (
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
        ):
            if addr in net and addr == net.broadcast_address:
                raise ValueError(
                    f"refusing to scan RFC 1918 broadcast address: {ip}"
                )


async def probe_port(
    ip: str,
    port: int,
    timeout: float,
    banner_grab: bool,
) -> PortResult:
    """Attempt a TCP connect to ``ip:port`` and optionally grab a banner."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=timeout
        )
    except asyncio.TimeoutError:
        return PortResult(port=port, state="filtered")
    except (ConnectionRefusedError, OSError):
        return PortResult(port=port, state="closed")

    banner: str | None = None
    try:
        if banner_grab:
            try:
                data = await asyncio.wait_for(reader.read(256), timeout=timeout)
                if data:
                    banner = data.decode("utf-8", errors="replace").strip() or None
            except (asyncio.TimeoutError, OSError):
                banner = None
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, asyncio.TimeoutError):
            pass
    return PortResult(port=port, state="open", banner=banner)


async def run_scan(
    ip: str,
    ports: list[int],
    concurrency: int,
    timeout: float,
    banner_grab: bool,
) -> list[PortResult]:
    """Scan ``ports`` on ``ip`` with a bounded concurrency semaphore."""
    sem = asyncio.Semaphore(max(1, concurrency))
    results: list[PortResult] = []
    total = len(ports)
    done = 0
    lock = asyncio.Lock()

    async def worker(p: int) -> None:
        nonlocal done
        async with sem:
            res = await probe_port(ip, p, timeout, banner_grab)
        async with lock:
            done += 1
            results.append(res)
            if done % 50 == 0 or done == total:
                pct = (done / total) * 100
                print(
                    f"\r  scanning... {done}/{total} ({pct:5.1f}%)",
                    end="",
                    file=sys.stderr,
                    flush=True,
                )

    await asyncio.gather(*(worker(p) for p in ports))
    print("", file=sys.stderr)  # newline after progress
    return results


def resolve_host(host: str) -> str:
    """Resolve ``host`` to a single IP address up front."""
    try:
        ipaddress.ip_address(host)
        return host  # already a literal IP
    except ValueError:
        pass
    info = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    if not info:
        raise ValueError(f"could not resolve host: {host}")
    return info[0][4][0]


def print_table(report: ScanReport, banner_grab: bool) -> None:
    """Print a final table of open ports."""
    print()
    print(f"Scan report for {report.host} ({report.resolved_ip})")
    print(f"Ports scanned: {report.ports_scanned}")
    if not report.open_ports:
        print("No open ports found.")
        return
    print(f"Open ports: {len(report.open_ports)}")
    print("-" * 60)
    header = f"{'PORT':>7}  {'STATE':<8}"
    if banner_grab:
        header += "  BANNER"
    print(header)
    print("-" * 60)
    for r in sorted(report.open_ports, key=lambda x: x.port):
        line = f"{r.port:>7}  {r.state:<8}"
        if banner_grab:
            line += f"  {r.banner or ''}"
        print(line)


def build_parser() -> argparse.ArgumentParser:
    """Construct the argument parser."""
    p = argparse.ArgumentParser(
        description="Defensive asyncio TCP connect port scanner.",
    )
    p.add_argument("--host", required=True, help="Target hostname or IP (single).")
    p.add_argument(
        "--ports",
        default="1-1024",
        help="Ports to scan, e.g. '80,443,8000-8100' (default: 1-1024).",
    )
    p.add_argument(
        "--concurrency", type=int, default=100, help="Max concurrent probes (100)."
    )
    p.add_argument(
        "--timeout", type=float, default=1.0, help="Per-port timeout seconds (1.0)."
    )
    p.add_argument("--output", help="Write JSON report to this path.")
    p.add_argument(
        "--banner-grab",
        action="store_true",
        help="Try reading first 256 bytes from open TCP ports.",
    )
    p.add_argument(
        "--scope",
        required=True,
        help="Path to JSON scope file authorizing hosts/ports (the real gate).",
    )
    p.add_argument(
        "--yes",
        action="store_true",
        help="Skip the interactive CONFIRM prompt (for CI).",
    )
    p.add_argument(
        "--ai-summary",
        action="store_true",
        help="After scanning, ask an LLM for a plain-language summary (optional).",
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
        help="Required. Confirms you own or are authorized to scan the target.",
    )
    return p


def ai_summary(report: ScanReport) -> None:
    """Ask the configured LLM for a plain-language summary of open ports."""
    lines = [
        f"- port {r.port}: {r.banner or '(no banner)'}" for r in report.open_ports
    ] or ["(no open ports found)"]
    system = (
        "You are a security analyst. Given a list of open TCP ports and any "
        "grabbed banners from a single host, write ONE short paragraph in plain "
        "language describing what the host appears to be and what deserves "
        "attention. Do not invent services that are not evidenced."
    )
    user = (
        f"Host: {report.host} ({report.resolved_ip})\n"
        f"Open ports and banners:\n" + "\n".join(lines)
    )
    try:
        verdict = llm_client.ask_llm_sync(system, user, max_tokens=400)
    except llm_client.LLMUnavailable as exc:
        print(f"\n[AI summary skipped] {exc}", file=sys.stderr)
        return
    print("\nAI summary:")
    print(verdict)


def main(argv: Iterable[str] | None = None) -> int:
    """Program entry point."""
    print(BANNER, file=sys.stderr)
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if not args.i_have_permission:
        print(
            "ERROR: You must pass --i-have-permission to run this tool.\n"
            "Only scan systems you OWN or have EXPLICIT WRITTEN PERMISSION to "
            "test. Unauthorized port scanning may be illegal.",
            file=sys.stderr,
        )
        return 2

    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"ERROR: invalid --ports: {exc}", file=sys.stderr)
        return 2

    # --- Scope enforcement (BEFORE any network activity) ---------------
    try:
        scope = scope_mod.load_scope(args.scope)
    except scope_mod.ScopeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if not scope_mod.confirm_scope(scope, args.scope, args.yes):
        return 2
    if not scope_mod.check_host(scope, args.host):
        print(
            f"ERROR: host {args.host!r} is NOT in scope 'hosts'. Refusing to scan.",
            file=sys.stderr,
        )
        return 2
    out_of_scope = [p for p in ports if not scope_mod.check_port(scope, p)]
    if out_of_scope:
        preview = ", ".join(str(p) for p in out_of_scope[:10])
        more = "" if len(out_of_scope) <= 10 else f" (+{len(out_of_scope) - 10} more)"
        print(
            f"ERROR: {len(out_of_scope)} port(s) are NOT in scope 'ports': "
            f"{preview}{more}. Refusing to scan.",
            file=sys.stderr,
        )
        return 2

    try:
        ip = resolve_host(args.host)
    except (ValueError, socket.gaierror) as exc:
        print(f"ERROR: resolution failed: {exc}", file=sys.stderr)
        return 2

    try:
        ensure_scannable(ip)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(
        f"Target {args.host} -> {ip}; scanning {len(ports)} port(s), "
        f"concurrency={args.concurrency}, timeout={args.timeout}s",
        file=sys.stderr,
    )

    try:
        results = asyncio.run(
            run_scan(ip, ports, args.concurrency, args.timeout, args.banner_grab)
        )
    except KeyboardInterrupt:
        print("\nInterrupted by user. Exiting.", file=sys.stderr)
        return 130

    report = ScanReport(
        host=args.host,
        resolved_ip=ip,
        ports_scanned=len(ports),
        open_ports=[r for r in results if r.state == "open"],
    )
    print_table(report, args.banner_grab)

    if args.ai_summary or args.llm_dry_run:
        llm_client.configure_llm(args.llm, dry_run=args.llm_dry_run)
        ai_summary(report)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                json.dump(report.to_dict(), fh, indent=2)
            print(f"\nJSON report written to {args.output}", file=sys.stderr)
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
