"""discovery/tls_info -- inspect the TLS certificate.

Opens a TLS connection to the target and reports issuer, validity window, SANs
and the signature algorithm. Flags a cert expiring in <30 days and a SHA-1
signature as weak. Read-only: no connection beyond the handshake is made.
"""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

from modules.modkit.base import Module, ModuleMeta, ModuleResult, Option


def _parse_dt(value: str):
    # OpenSSL format: 'Jun  1 12:00:00 2026 GMT'
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except Exception:  # noqa: BLE001
        return None


class TlsInfo(Module):
    META = ModuleMeta(
        id="discovery/tls_info",
        name="TLS certificate info",
        description="Pull the server certificate; report issuer, expiry, SANs and "
        "signature algorithm. Flags expiring_soon (<30d) and weak SHA-1 algorithms.",
        kind="discovery",
        references=["RFC-5280"],
        severity="info",
        options=[
            Option("URL", required=True, kind="url", description="Target https URL"),
        ],
        authors=["recon-suite"],
    )

    async def run(self, ctx: "ModuleContext") -> ModuleResult:  # type: ignore[name-defined]
        parts = urlsplit(ctx.opt("URL"))
        host = parts.hostname
        port = parts.port or (443 if parts.scheme == "https" else 443)
        if parts.scheme != "https":
            return ModuleResult(
                status="not_vulnerable",
                summary="Target is not https; no TLS certificate to inspect",
                evidence={"scheme": parts.scheme},
            )

        ctxssl = ssl.create_default_context()
        ctxssl.check_hostname = False
        ctxssl.verify_mode = ssl.CERT_NONE  # we only read the cert, do not trust it
        import asyncio

        def _fetch():
            with socket.create_connection((host, port), timeout=10) as sock:
                with ctxssl.wrap_socket(sock, server_hostname=host) as ss:
                    return ss.getpeercert()

        try:
            cert = await asyncio.get_event_loop().run_in_executor(None, _fetch)
        except Exception as exc:  # noqa: BLE001
            return ModuleResult(
                status="indeterminate",
                summary=f"TLS handshake failed: {type(exc).__name__}: {exc}",
                evidence={"host": host, "port": port, "error": str(exc)},
            )

        issuer = dict(x[0] for x in cert.get("issuer", ()))
        subject = dict(x[0] for x in cert.get("subject", ()))
        sans = [v for (t, v) in cert.get("subjectAltName", ()) if t == "DNS"]
        not_after = _parse_dt(cert.get("notAfter", ""))
        days_left = (not_after - datetime.now(timezone.utc)).days if not_after else None
        sig_algo = cert.get("signatureAlgorithm", "") or ""
        expiring = days_left is not None and days_left < 30
        weak = "sha1" in sig_algo.lower()

        evidence = {
            "host": host,
            "issuer": issuer.get("organizationName") or issuer.get("commonName"),
            "subject_cn": subject.get("commonName"),
            "not_before": cert.get("notBefore"),
            "not_after": cert.get("notAfter"),
            "days_left": days_left,
            "san": sans[:50],
            "signature_algorithm": sig_algo,
            "expiring_soon": expiring,
            "weak_algo": weak,
        }
        findings = []
        status = "ok"
        if expiring:
            findings.append({
                "source": "modkit", "target": ctx.opt("URL"),
                "title": f"TLS certificate expires in {days_left} day(s)",
                "severity": "medium", "evidence": str(evidence)[:500],
            })
            status = "vulnerable"
        if weak:
            findings.append({
                "source": "modkit", "target": ctx.opt("URL"),
                "title": f"TLS certificate uses weak signature: {sig_algo}",
                "severity": "medium", "evidence": sig_algo,
            })
            status = "vulnerable"
        summary = f"Issuer {evidence['issuer']}, {days_left} day(s) left" + (
            " [expiring]" if expiring else ""
        ) + (" [weak algo]" if weak else "")
        return ModuleResult(status=status, summary=summary, evidence=evidence, findings=findings)
