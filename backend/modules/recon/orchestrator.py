"""Recon pipeline: subdomain discovery -> Shodan enrichment -> normalized findings."""
import asyncio
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

from ..intel import shodan_client
from . import wrapper

SHODAN_DELAY = 1.0        # seconds between host lookups (Shodan allows ~1 request/s)
SHODAN_MAX_HOSTS = 50     # cap per run; the rest is listed as "not_looked_up"
PENDING_PATH = Path(__file__).resolve().parents[3] / "reports" / "pending_findings.jsonl"

_reports_transport = None  # tests set this to an httpx.MockTransport


def _finding(source, target, title, severity, evidence):
    return {"source": source, "target": target, "title": title,
            "severity": severity, "evidence": evidence}


def _subdomain_findings(enum):
    out = []
    for row in enum["subdomains"]:
        out.append(_finding("subdork", row["host"], "Subdomain discovered", "info",
                            {"ips": row["ips"], "sources": row["sources"]}))
        outside = [d["ip"] for d in row.get("ip_details", []) if not d["in_scope"]]
        if outside:
            out.append(_finding("subdork", row["host"],
                                "Subdomain resolves to out-of-scope IP (not enriched)", "info",
                                {"out_of_scope_ips": outside}))
    return out


def _shodan_findings(ip, hostnames, data):
    out = []
    for cve in data["vulns"]:
        d = data["vuln_details"].get(cve, {})
        out.append(_finding("shodan", ip, f"{cve} reported by Shodan", "high", {
            "cve": cve, "cvss": d.get("cvss"), "summary": d.get("summary"),
            "ports": d.get("ports", []), "verified": d.get("verified", False),
            "hostnames": hostnames,
            "note": "Shodan infers most CVEs from version banners; confirm before reporting as exploitable.",
        }))
    seen = set()
    for svc in data["services"]:
        if svc["port"] is None:
            continue
        seen.add(svc["port"])
        label = " ".join(x for x in (svc["product"], svc["version"]) if x)
        title = f"Open port {svc['port']}/{svc['transport']}" + (f" ({label})" if label else "")
        out.append(_finding("shodan", ip, title, "low", {
            "port": svc["port"], "transport": svc["transport"], "product": svc["product"],
            "version": svc["version"], "banner": svc["banner"], "seen": svc["timestamp"],
            "hostnames": hostnames,
        }))
    for port in data["ports"]:
        if port not in seen:
            out.append(_finding("shodan", ip, f"Open port {port}", "low",
                                {"port": port, "hostnames": hostnames}))
    out.append(_finding("shodan", ip, "Shodan host profile", "info", {
        "org": data["org"], "isp": data["isp"], "asn": data["asn"], "os": data["os"],
        "tags": data["tags"], "hostnames": sorted(set(hostnames) | set(data["hostnames"])),
        "last_update": data["last_update"],
    }))
    return out


async def _shodan_stage(enum, use_shodan):
    by_ip, outside = {}, set()
    for row in enum["subdomains"]:
        for d in row.get("ip_details", []):
            if d["in_scope"]:
                by_ip.setdefault(d["ip"], []).append(row["host"])
            else:
                outside.add(d["ip"])
    results = {"status": "ok", "hosts": {}, "no_data": [], "errors": {},
               "not_looked_up": [], "skipped_out_of_scope": sorted(outside)}
    findings = []

    if not use_shodan:
        results.update(status="skipped", reason="use_shodan=False")
    elif not shodan_client.is_configured():
        results.update(status="skipped", reason="set SHODAN_API_KEY")
    elif not by_ip:
        results.update(status="skipped", reason="no in-scope IPs resolved")
    if results["status"] == "skipped":
        results["not_looked_up"] = sorted(by_ip)
        return results, findings

    targets = sorted(by_ip)
    results["not_looked_up"] = targets[SHODAN_MAX_HOSTS:]
    for i, ip in enumerate(targets[:SHODAN_MAX_HOSTS]):
        if i and SHODAN_DELAY:
            await asyncio.sleep(SHODAN_DELAY)
        try:
            data = await shodan_client.host(ip)
        except shodan_client.ShodanError as e:
            if e.status == 404:          # Shodan has never indexed this address
                results["no_data"].append(ip)
                continue
            results["errors"][ip] = str(e)
            if e.status in (401, 403):   # bad key / plan - every further call fails the same way
                results["status"] = "failed"
                results["not_looked_up"] = targets[i + 1:]
                break
            continue
        except (shodan_client.OutOfScope, shodan_client.ShodanUnavailable) as e:
            results["errors"][ip] = str(e)
            continue
        results["hosts"][ip] = data
        findings.extend(_shodan_findings(ip, sorted(by_ip[ip]), data))
    if results["status"] == "ok" and results["errors"]:
        results["status"] = "partial"
    return results, findings


def to_wire(finding, *, domain=None, stamp=None):
    """Shape a finding for the reports module, whose model wants `evidence` as a string.

    In-process findings keep structured evidence; on the wire (and in the
    pending cache, which reports imports with the same model) it is JSON text.
    """
    evidence = finding["evidence"]
    if not isinstance(evidence, str):
        evidence = json.dumps(evidence, ensure_ascii=False, sort_keys=True)
    wire = {**finding, "evidence": evidence,
            "detected_at": stamp or datetime.now(timezone.utc).isoformat(timespec="seconds")}
    if domain:
        wire["domain"] = domain
    return wire


def _reports_url():
    return f"http://127.0.0.1:{os.environ.get('PORT') or 8900}/api/reports/finding"


def _pending_path():
    return Path(os.environ.get("RECON_PENDING_FINDINGS") or PENDING_PATH)


async def push_findings(findings, *, domain=None):
    """POST each finding to the reports module; whatever is not accepted goes to the JSONL cache.

    A 404 (endpoint not there yet) or an unreachable server stops further
    attempts for this batch, so the remainder is cached without N more failures.
    """
    summary = {"url": _reports_url(), "pushed": 0, "cached": 0, "cache_path": None, "reason": None}
    if not findings:
        return summary
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    findings = [to_wire(f, domain=domain, stamp=stamp) for f in findings]
    pending = []
    kwargs = {"timeout": 10.0, "trust_env": False}  # loopback: never via the proxy
    if _reports_transport is not None:
        kwargs["transport"] = _reports_transport
    async with httpx.AsyncClient(**kwargs) as client:
        down = False
        for f in findings:
            if down:
                pending.append(f)
                continue
            try:
                resp = await client.post(summary["url"], json=f)
            except httpx.HTTPError as e:
                down, summary["reason"] = True, f"reports endpoint unreachable ({e.__class__.__name__})"
                pending.append(f)
                continue
            if resp.is_success:
                summary["pushed"] += 1
                continue
            pending.append(f)
            summary["reason"] = f"reports endpoint answered HTTP {resp.status_code}"
            if resp.status_code == 404:
                down = True
    if pending:
        path = _pending_path()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as fh:
                for f in pending:
                    fh.write(json.dumps(f, ensure_ascii=False) + "\n")
            summary["cached"], summary["cache_path"] = len(pending), str(path)
        except OSError as e:
            summary["reason"] = f"{summary['reason']}; cache write failed: {e}"
            summary["lost"] = len(pending)
    return summary


async def _run(domain, *, use_shodan, brute, push):
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    stages, findings = [], []

    t0 = time.monotonic()
    enum = await wrapper.enumerate_subdomains(domain, brute=brute, resolve=True)
    stages.append({"name": "subdomains", "duration": round(time.monotonic() - t0, 3), "results": enum})
    findings.extend(_subdomain_findings(enum))

    t0 = time.monotonic()
    shodan_results, shodan_findings = await _shodan_stage(enum, use_shodan)
    stages.append({"name": "shodan", "duration": round(time.monotonic() - t0, 3),
                   "results": shodan_results})
    findings.extend(shodan_findings)

    report = {"domain": enum["domain"], "started_at": started, "stages": stages, "findings": findings}
    if push:
        report["delivery"] = await push_findings(findings, domain=enum["domain"])
    return report


async def run_recon(domain: str, *, use_shodan: bool = True, brute: bool = False) -> dict:
    """Full run. Returns the stage-by-stage report and pushes findings to the reports module."""
    return await _run(domain, use_shodan=use_shodan, brute=brute, push=True)


async def run_recon_report_inproc(domain: str, *, use_shodan: bool = True, brute: bool = False) -> dict:
    """Same report as run_recon, without any HTTP push or cache write."""
    return await _run(domain, use_shodan=use_shodan, brute=brute, push=False)


async def run_recon_inproc(domain: str, *, use_shodan: bool = True, brute: bool = False) -> list[dict]:
    """In-process variant: returns the findings list directly; nothing is pushed or cached."""
    return (await run_recon_report_inproc(domain, use_shodan=use_shodan, brute=brute))["findings"]
