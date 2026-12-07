#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OWASP Top 10 (2021) category checks.

Every check has the signature ``async def check_aXX(url, session) -> list[dict]``
and returns normalized findings of the shape::

    {
        "source": "owasp",
        "target": <url>,
        "title": <str>,
        "severity": "info|low|medium|high|critical",
        "category": "A01".."A10",
        "evidence": <str>,
        "cwe": <str>,
        "remediation": <str>,
    }

Checks never raise through to the caller for an ordinary network error; they
swallow per-request failures and simply return fewer findings. The orchestrator
additionally wraps each whole check in try/except so one bad check can't kill a
run. Nothing here touches scope directly except A03, which must author a temp
scope file for the external sqli/xss scanner subprocesses (the scanners enforce
their own scope). The orchestrator is responsible for the top-level scope gate.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import socket
import ssl
import sys
import tempfile
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import parse_qs, urlparse

try:
    import httpx
except ImportError:  # pragma: no cover
    httpx = None  # type: ignore

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import rsa
except ImportError:  # pragma: no cover
    x509 = None  # type: ignore
    rsa = None  # type: ignore


# ---------------------------------------------------------------------------
# Paths (the external scanners reused by A03)
# ---------------------------------------------------------------------------
_HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
SCANNERS_DIR = os.environ.get("RECON_SCANNERS_DIR") or os.path.join(_HERE, "tools", "scanners")


# ---------------------------------------------------------------------------
# Finding builder + small HTTP helpers
# ---------------------------------------------------------------------------
def build_finding(
    url: str,
    title: str,
    severity: str,
    category: str,
    evidence: str,
    cwe: str,
    remediation: str,
) -> dict:
    """Assemble one normalized OWASP finding dict."""
    if severity not in ("info", "low", "medium", "high", "critical"):
        severity = "info"
    return {
        "source": "owasp",
        "target": url,
        "title": title,
        "severity": severity,
        "category": category,
        "evidence": (evidence or "")[:1000],
        "cwe": cwe,
        "remediation": remediation,
    }


def _base(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def _at(url: str, path: str) -> str:
    """Join a root-relative path onto the target's scheme+netloc."""
    if path.startswith("http://") or path.startswith("https://"):
        return path
    return _base(url) + ("" if path.startswith("/") else "/") + path


async def _get(session, url: str, **kw):
    """GET returning the response, or None on any transport error."""
    if session is None:
        return None
    try:
        return await session.get(url, **kw)
    except Exception:  # noqa: BLE001 - probes must not crash the check
        return None


async def _request(session, method: str, url: str, **kw):
    if session is None:
        return None
    try:
        return await session.request(method, url, **kw)
    except Exception:  # noqa: BLE001
        return None


def _text(resp) -> str:
    if resp is None:
        return ""
    try:
        return resp.text or ""
    except Exception:  # noqa: BLE001
        return ""


# ---------------------------------------------------------------------------
# MurmurHash3 x86_32 (stdlib; mmh3-compatible signed output) for favicon hashes
# ---------------------------------------------------------------------------
def murmur3_x86_32(data: bytes, seed: int = 0) -> int:
    """Pure-Python MurmurHash3 x86 32-bit. Matches ``mmh3.hash`` (signed int)."""
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    rounded = (length // 4) * 4
    for i in range(0, rounded, 4):
        k1 = data[i] | (data[i + 1] << 8) | (data[i + 2] << 16) | (data[i + 3] << 24)
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = data[rounded:]
    k1 = 0
    tl = len(tail)
    if tl >= 3:
        k1 ^= tail[2] << 16
    if tl >= 2:
        k1 ^= tail[1] << 8
    if tl >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    if h1 & 0x80000000:
        return -((h1 ^ 0xFFFFFFFF) + 1)
    return h1


# ===========================================================================
# A01, Broken Access Control
# ===========================================================================
async def check_a01(url: str, session) -> list[dict]:
    out: list[dict] = []

    # 1) CORS misconfiguration: reflected Origin + credentials.
    resp = await _get(session, url, headers={"Origin": "https://evil.example"})
    if resp is not None:
        acao = resp.headers.get("access-control-allow-origin", "")
        acac = resp.headers.get("access-control-allow-credentials", "")
        if acao.strip() in ("https://evil.example", "*") and acac.strip().lower() == "true":
            out.append(build_finding(
                url, "CORS misconfiguration reflects arbitrary Origin with credentials",
                "high", "A01",
                f"Access-Control-Allow-Origin: {acao}; Access-Control-Allow-Credentials: {acac}",
                "CWE-942",
                "Never reflect the Origin header with credentials enabled; use an explicit allow-list "
                "of trusted origins and avoid combining a wildcard with Allow-Credentials.",
            ))

    # 2) Path traversal probes.
    for probe in ("/../../etc/passwd", "/..%2f..%2fetc/passwd", "/....//....//etc/passwd"):
        r = await _get(session, _at(url, probe))
        body = _text(r)
        if "root:x:0:0:" in body or "root:x:0:" in body:
            out.append(build_finding(
                url, f"Path traversal exposes /etc/passwd via {probe}",
                "critical", "A01",
                "Response contained 'root:x:0:', local file disclosure.",
                "CWE-22",
                "Canonicalize and validate all file paths against an allow-list; never build "
                "filesystem paths from untrusted input.",
            ))
            break

    # 3) Exposed sensitive files / directories.
    exposed = [
        (".git/HEAD", "ref:", "high", "Exposed .git repository metadata (.git/HEAD)"),
        (".env", "=", "high", "Exposed environment file (.env)"),
        (".svn/entries", "", "medium", "Exposed Subversion metadata (.svn/entries)"),
        (".DS_Store", "", "low", "Exposed macOS .DS_Store directory index"),
        ("admin", "", "info", "Administrative path /admin is reachable"),
    ]
    for path, needle, sev, title in exposed:
        r = await _get(session, _at(url, path))
        if r is None or r.status_code != 200:
            continue
        body = _text(r)
        if needle and needle not in body:
            continue
        # Guard against SPA catch-alls returning HTML 200 for everything.
        if path in (".git/HEAD", ".env", ".svn/entries") and "<html" in body.lower():
            continue
        out.append(build_finding(
            url, title, sev, "A01",
            f"HTTP 200 at /{path} ({len(body)} bytes). Snippet: {body[:120]!r}",
            "CWE-548",
            "Block access to VCS directories, dotfiles and admin paths at the web server / "
            "reverse proxy; serve only intended document roots.",
        ))

    # 4) Dangerous HTTP methods via OPTIONS.
    r = await _request(session, "OPTIONS", _base(url) + "/")
    if r is not None:
        allow = (r.headers.get("allow", "") + " " + r.headers.get("access-control-allow-methods", "")).upper()
        dangerous = [m for m in ("PUT", "DELETE", "TRACE", "PATCH") if m in allow]
        if dangerous:
            out.append(build_finding(
                url, f"Dangerous HTTP methods advertised: {', '.join(dangerous)}",
                "medium", "A01",
                f"OPTIONS / responded with Allow: {r.headers.get('allow', '')!r}",
                "CWE-650",
                "Disable write/debug HTTP methods (PUT, DELETE, TRACE, PATCH) unless explicitly "
                "required and access-controlled.",
            ))
    return out


# ===========================================================================
# A02, Cryptographic Failures
# ===========================================================================
def _inspect_cert(host: str, port: int, timeout: float) -> list[dict]:
    """Grab and parse the leaf certificate without trusting it. Returns a list
    of (title, severity, evidence, cwe, remediation) tuples flattened later."""
    issues: list[tuple] = []
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
    except Exception as exc:  # noqa: BLE001
        return [("TLS handshake failed", "info",
                 f"Could not retrieve certificate from {host}:{port}: {exc}",
                 "CWE-326", "Ensure the service presents a valid TLS certificate.")]
    if der is None or x509 is None:
        return issues
    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception as exc:  # noqa: BLE001
        return [("Certificate parse error", "info", str(exc), "CWE-326", "")]

    now = datetime.now(timezone.utc)
    try:
        not_after = cert.not_valid_after_utc
    except AttributeError:  # older cryptography
        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
    if not_after < now:
        issues.append(("Expired TLS certificate", "high",
                       f"Certificate expired at {not_after.isoformat()}.",
                       "CWE-324", "Renew the certificate and automate rotation."))

    if cert.issuer == cert.subject:
        issues.append(("Self-signed TLS certificate", "medium",
                       f"Issuer equals subject: {cert.subject.rfc4514_string()}",
                       "CWE-295", "Use a certificate signed by a trusted CA."))

    try:
        sig_alg = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else ""
    except Exception:  # noqa: BLE001
        sig_alg = ""
    if sig_alg and ("sha1" in sig_alg.lower() or "md5" in sig_alg.lower()):
        issues.append(("Weak certificate signature algorithm", "medium",
                       f"Signature hash algorithm: {sig_alg}",
                       "CWE-327", "Reissue the certificate with SHA-256 or stronger."))

    pub = cert.public_key()
    if rsa is not None and isinstance(pub, rsa.RSAPublicKey) and pub.key_size < 2048:
        issues.append(("Weak RSA public key (<2048 bit)", "high",
                       f"RSA key size: {pub.key_size} bits",
                       "CWE-326", "Use at least a 2048-bit RSA key (or an ECDSA P-256 key)."))
    return issues


async def check_a02(url: str, session) -> list[dict]:
    out: list[dict] = []
    p = urlparse(url)

    # 1) HTTP -> HTTPS downgrade: does the http:// origin serve content w/o redirect?
    http_url = url if p.scheme == "http" else "http://" + p.netloc + (p.path or "/")
    r = await _get(session, http_url, follow_redirects=False)
    if r is not None:
        loc = r.headers.get("location", "")
        if r.status_code < 300 or (300 <= r.status_code < 400 and not loc.lower().startswith("https://")):
            out.append(build_finding(
                url, "Plaintext HTTP served without redirect to HTTPS",
                "medium", "A02",
                f"GET {http_url} -> HTTP {r.status_code}"
                + (f", Location: {loc}" if loc else " (no redirect)"),
                "CWE-319",
                "Redirect all HTTP traffic to HTTPS and serve sensitive content only over TLS.",
            ))

    # 2) TLS certificate inspection (https targets only).
    if p.scheme == "https":
        host = p.hostname or ""
        port = p.port or 443
        timeout = getattr(getattr(session, "timeout", None), "connect", None) or 10.0
        try:
            cert_issues = await asyncio.to_thread(_inspect_cert, host, port, float(timeout))
        except Exception:  # noqa: BLE001
            cert_issues = []
        for title, sev, evidence, cwe, rem in cert_issues:
            out.append(build_finding(url, title, sev, "A02", evidence, cwe, rem))

    # 3) HSTS header presence / strength.
    main = await _get(session, url)
    if main is not None:
        hsts = main.headers.get("strict-transport-security", "")
        if not hsts:
            if p.scheme == "https":
                out.append(build_finding(
                    url, "Missing Strict-Transport-Security header",
                    "medium", "A02", "No HSTS header on an HTTPS response.",
                    "CWE-523",
                    "Send Strict-Transport-Security with a max-age of at least 15768000 seconds.",
                ))
        else:
            max_age = 0
            for part in hsts.split(";"):
                part = part.strip().lower()
                if part.startswith("max-age="):
                    try:
                        max_age = int(part.split("=", 1)[1])
                    except ValueError:
                        max_age = 0
            if max_age < 15768000:
                out.append(build_finding(
                    url, "Strict-Transport-Security max-age too short",
                    "low", "A02", f"HSTS: {hsts!r} (max-age={max_age})",
                    "CWE-523", "Increase HSTS max-age to at least 15768000 seconds (6 months).",
                ))

        # 4) Auth-looking cookies missing Secure / HttpOnly / SameSite.
        for cookie in main.headers.get_list("set-cookie"):
            name = cookie.split("=", 1)[0].strip().lower()
            if not any(tok in name for tok in ("session", "auth", "token", "sid", "jwt")):
                continue
            low = cookie.lower()
            missing = [flag for flag, tok in
                       (("Secure", "secure"), ("HttpOnly", "httponly"), ("SameSite", "samesite"))
                       if tok not in low]
            if missing:
                out.append(build_finding(
                    url, f"Auth cookie '{name}' missing {', '.join(missing)}",
                    "medium", "A02", f"Set-Cookie: {cookie[:160]}",
                    "CWE-614",
                    "Set Secure, HttpOnly and SameSite on all session/authentication cookies.",
                ))
    return out


# ===========================================================================
# A03, Injection (reuse external sqli/xss scanners + header injection probe)
# ===========================================================================
def _write_scanner_scope(url: str) -> str:
    """Author a temp scope file authorizing this URL for the scanner subprocess.

    Starts from the current backend scope if one is loaded, then appends the
    target URL prefix so the scanner's own second-line scope check passes.
    """
    data = {"hosts": [], "ports": [], "url_prefixes": []}
    try:
        import scope as scope_mod  # backend scope module
        sc = scope_mod.get_current_scope()
        if sc is not None:
            data = sc.to_dict()
            data.setdefault("hosts", [])
            data.setdefault("ports", [])
            data.setdefault("url_prefixes", [])
    except Exception:  # noqa: BLE001
        pass
    p = urlparse(url)
    for pref in (_base(url) + "/", url, f"{p.scheme}://{p.netloc}:"):
        if pref not in data["url_prefixes"]:
            data["url_prefixes"] = list(data["url_prefixes"]) + [pref]
    host = p.hostname or ""
    if host and host not in data["hosts"]:
        data["hosts"] = list(data["hosts"]) + [host]
    fd, path = tempfile.mkstemp(prefix="owasp_scope_", suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    return path


async def _run_scanner(script: str, params: list[str], url: str, kind: str) -> list[dict]:
    """Run an external scanner CLI against ``url`` and normalize its findings."""
    if not params:
        return []
    scope_path = _write_scanner_scope(url)
    fd, outpath = tempfile.mkstemp(prefix=f"owasp_{kind}_", suffix=".json")
    os.close(fd)
    args = [sys.executable, os.path.join(SCANNERS_DIR, script),
            "--url", url, "--scope", scope_path, "--yes", "--i-have-permission",
            "--output", outpath]
    for prm in params:
        args += ["--param", prm]
    findings: list[dict] = []
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=SCANNERS_DIR,
        )
        await proc.communicate()
        report: dict = {}
        if os.path.exists(outpath):
            try:
                with open(outpath, "r", encoding="utf-8") as fh:
                    report = json.load(fh)
            except (OSError, json.JSONDecodeError):
                report = {}
        for f in report.get("findings", []):
            if kind == "sqli":
                conf = (f.get("confidence") or "low").lower()
                sev = {"high": "critical", "medium": "high", "low": "medium"}.get(conf, "high")
                title = f"SQL injection in '{f.get('param')}' ({f.get('technique')})"
                evid = (f.get("evidence") or "")[:400]
                cwe = "CWE-89"
                rem = "Use parameterized queries / prepared statements; never concatenate input into SQL."
            else:
                conf = (f.get("confidence") or "low").lower()
                sev = {"high": "high", "medium": "medium", "low": "low"}.get(conf, "low")
                title = (f"Reflected XSS in '{f.get('param')}' "
                         f"({f.get('context')}/{f.get('reflection')})")
                evid = (f.get("snippet") or "")[:400]
                cwe = "CWE-79"
                rem = "Context-aware output encoding and a strict Content-Security-Policy."
            fnd = build_finding(report.get("url") or url, title, sev, "A03", evid, cwe, rem)
            fnd["payload"] = f.get("payload") or ""
            findings.append(fnd)
    except Exception as exc:  # noqa: BLE001
        findings.append(build_finding(
            url, f"{kind} scanner subprocess error", "info", "A03",
            str(exc)[:300], "CWE-89" if kind == "sqli" else "CWE-79", ""))
    finally:
        for pth in (scope_path, outpath):
            try:
                os.unlink(pth)
            except OSError:
                pass
    return findings


async def check_a03(url: str, session) -> list[dict]:
    out: list[dict] = []
    params = list(parse_qs(urlparse(url).query).keys())

    if params:
        sqli = await _run_scanner("sqli_scanner.py", params, url, "sqli")
        xss = await _run_scanner("xss_scanner.py", params, url, "xss")
        out.extend(sqli)
        out.extend(xss)

    # HTTP header injection via X-Forwarded-Host reflection.
    marker = "evil-owasp-probe.example"
    r = await _get(session, url, headers={
        "X-Forwarded-Host": marker,
        "X-Forwarded-For": "127.0.0.1",
    })
    body = _text(r)
    if r is not None:
        reflected_body = marker in body
        reflected_hdr = any(marker in v for v in r.headers.values())
        reflected_loc = marker in r.headers.get("location", "")
        if reflected_body or reflected_hdr or reflected_loc:
            where = "redirect Location" if reflected_loc else ("response header" if reflected_hdr else "response body")
            out.append(build_finding(
                url, "Host header / X-Forwarded-Host reflection",
                "medium", "A03",
                f"X-Forwarded-Host value reflected in {where}.",
                "CWE-644",
                "Do not trust X-Forwarded-Host / Host for building absolute URLs or links; "
                "validate against an allow-list of expected hostnames.",
            ))
    return out


# ===========================================================================
# A04, Insecure Design (lightweight, info-level)
# ===========================================================================
async def check_a04(url: str, session) -> list[dict]:
    out: list[dict] = []

    # Rate-limiting probe on sensitive auth endpoints that actually exist.
    for path in ("login", "register", "forgot-password"):
        target = _at(url, path)
        probe = await _get(session, target)
        if probe is None or probe.status_code >= 400:
            continue  # endpoint not present; nothing to say
        tasks = [_get(session, target) for _ in range(20)]
        try:
            results = await asyncio.wait_for(asyncio.gather(*tasks), timeout=5.0)
        except asyncio.TimeoutError:
            results = []
        statuses = [r.status_code for r in results if r is not None]
        bodies = " ".join(_text(r).lower()[:200] for r in results if r is not None)
        throttled = any(s == 429 for s in statuses) or "captcha" in bodies
        if statuses and not throttled:
            out.append(build_finding(
                url, f"No rate limiting observed on /{path}",
                "info", "A04",
                f"Sent {len(statuses)} requests in <5s; no 429 and no CAPTCHA observed.",
                "CWE-307",
                "Apply rate limiting / account lockout / CAPTCHA on authentication and "
                "account-recovery endpoints to resist brute force and abuse.",
            ))

    # Guess common admin interfaces (design-level exposure).
    reachable = []
    for path in ("administrator", "wp-admin", "manage", "console", "dashboard"):
        r = await _get(session, _at(url, path))
        if r is not None and r.status_code == 200:
            reachable.append("/" + path)
    if reachable:
        out.append(build_finding(
            url, "Common administrative interfaces reachable",
            "info", "A04",
            "Reachable admin-style paths: " + ", ".join(reachable),
            "CWE-1059",
            "Place administrative interfaces behind authentication and network restrictions; "
            "do not expose them on the public document root.",
        ))
    return out


# ===========================================================================
# A05, Security Misconfiguration
# ===========================================================================
_SEC_HEADERS = [
    ("content-security-policy", "Content-Security-Policy", "medium", "CWE-1021"),
    ("x-frame-options", "X-Frame-Options", "medium", "CWE-1021"),
    ("x-content-type-options", "X-Content-Type-Options", "low", "CWE-693"),
    ("referrer-policy", "Referrer-Policy", "low", "CWE-200"),
    ("permissions-policy", "Permissions-Policy", "low", "CWE-693"),
]

_ERROR_SIGNATURES = [
    "you have an error in your sql syntax", "warning: mysql", "unclosed quotation mark",
    "pg_query", "psql:", "sqlite3.operationalerror", "traceback (most recent call last)",
    "java.lang.", "system.data.sqlclient", "odbc sql", "ora-01756", "org.hibernate",
]


async def check_a05(url: str, session) -> list[dict]:
    out: list[dict] = []
    main = await _get(session, url)

    if main is not None:
        for key, label, sev, cwe in _SEC_HEADERS:
            if key not in main.headers:
                out.append(build_finding(
                    url, f"Missing security header: {label}",
                    sev, "A05", f"{label} not present on the response.",
                    cwe, f"Add the {label} response header with an appropriate policy.",
                ))
        # Server banner disclosure (feeds the version/CVE module).
        for hdr in ("server", "x-powered-by"):
            val = main.headers.get(hdr, "")
            if val and any(ch.isdigit() for ch in val):
                out.append(build_finding(
                    url, f"Version disclosure via {hdr.title()} header",
                    "info", "A05", f"{hdr.title()}: {val}",
                    "CWE-200",
                    "Suppress or genericize version banners in response headers.",
                ))

    # Directory listing enabled.
    for d in ("/uploads/", "/files/", "/images/", "/backup/"):
        r = await _get(session, _at(url, d))
        if r is not None and r.status_code == 200 and "index of /" in _text(r).lower():
            out.append(build_finding(
                url, f"Directory listing enabled at {d}",
                "medium", "A05", f"'Index of /' autoindex page served at {d}.",
                "CWE-548", "Disable automatic directory indexing (e.g. Apache Options -Indexes).",
            ))

    # Default / diagnostic pages.
    for page in ("/phpinfo.php", "/test.php", "/info.php", "/server-status", "/server-info"):
        r = await _get(session, _at(url, page))
        if r is None or r.status_code != 200:
            continue
        body = _text(r).lower()
        looks_real = ("phpinfo" in page and "phpinfo()" in body) or \
                     ("server-status" in page and "apache server status" in body) or \
                     page in ("/test.php", "/info.php", "/server-info")
        if looks_real:
            out.append(build_finding(
                url, f"Exposed default/diagnostic page {page}",
                "medium", "A05", f"HTTP 200 at {page}.",
                "CWE-200", "Remove phpinfo/test/status diagnostic pages from production.",
            ))

    # Verbose error disclosure.
    r = await _get(session, _at(url, "/?id='"))
    body = _text(r).lower()
    for sig in _ERROR_SIGNATURES:
        if sig in body:
            out.append(build_finding(
                url, "Verbose error message disclosure",
                "low", "A05", f"Error signature observed: {sig!r}",
                "CWE-209",
                "Return generic error pages; log detailed errors server-side only.",
            ))
            break
    return out


# ===========================================================================
# A06, Vulnerable and Outdated Components
# ===========================================================================
async def _version_lookup_hook(component: str, version: str) -> None:
    """Best-effort hook into Agent 2's version/CVE module, if present. Never raises."""
    if httpx is None:
        return
    url = f"http://127.0.0.1:{os.environ.get('PORT') or 8900}/api/versions/lookup"
    try:
        async with httpx.AsyncClient(timeout=3.0, trust_env=False) as client:
            await client.post(url, json={"component": component, "version": version})
    except Exception:  # noqa: BLE001
        pass


async def check_a06(url: str, session) -> list[dict]:
    out: list[dict] = []
    main = await _get(session, url)
    if main is not None:
        for hdr in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
            val = main.headers.get(hdr, "")
            if not val:
                continue
            out.append(build_finding(
                url, f"Component fingerprint from {hdr.title()}",
                "info", "A06", f"{hdr.title()}: {val}",
                "CWE-1104",
                "Track component versions and patch promptly; remove version banners from responses.",
            ))
            await _version_lookup_hook(hdr.title(), val)

        body = _text(main)
        low = body.lower()
        # <meta name="generator">
        import re
        m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
                      body, re.IGNORECASE)
        if m:
            gen = m.group(1)
            out.append(build_finding(
                url, f"CMS/framework fingerprint via meta generator: {gen}",
                "info", "A06", f"<meta name=generator content={gen!r}>",
                "CWE-1104", "Remove the generator meta tag and keep the platform patched.",
            ))
            await _version_lookup_hook("generator", gen)
        # Known framework path fingerprints.
        for needle, name in (("/wp-content/", "WordPress"), ("/wp-includes/", "WordPress"),
                             ("/sites/default/files/", "Drupal"), ("/media/jui/", "Joomla"),
                             ("/_next/", "Next.js"), ("/cdn-cgi/", "Cloudflare")):
            if needle in low:
                out.append(build_finding(
                    url, f"Framework fingerprint: {name}",
                    "info", "A06", f"Found asset path {needle!r} in HTML.",
                    "CWE-1104", f"Confirm {name} is fully patched and remove unused components.",
                ))

    # Favicon hash (mmh3-compatible) for framework fingerprinting.
    fav = await _get(session, _at(url, "/favicon.ico"))
    if fav is not None and fav.status_code == 200 and fav.content:
        b64 = base64.encodebytes(fav.content)
        mm = murmur3_x86_32(b64)
        import hashlib
        sha = hashlib.sha256(fav.content).hexdigest()
        out.append(build_finding(
            url, "Favicon fingerprint hash",
            "info", "A06",
            f"mmh3={mm} sha256={sha[:32]}… ({len(fav.content)} bytes). "
            "Compare against favicon-hash databases (e.g. Shodan http.favicon.hash).",
            "CWE-1104", "Favicon hashes can reveal the underlying framework/appliance.",
        ))
    return out


# ===========================================================================
# A07, Identification and Authentication Failures
# ===========================================================================
async def check_a07(url: str, session) -> list[dict]:
    out: list[dict] = []
    import re

    main = await _get(session, url)
    body = _text(main)
    low = body.lower()
    has_login_form = "<form" in low and ("type=\"password\"" in low or "type='password'" in low
                                          or 'type=password' in low)
    if not has_login_form:
        # Try a conventional /login page too.
        lr = await _get(session, _at(url, "login"))
        lbody = _text(lr)
        if "<form" in lbody.lower() and "password" in lbody.lower():
            main, body, low, has_login_form = lr, lbody, lbody.lower(), True

    if has_login_form:
        # Weak password policy indicators in the markup.
        pw_block = low
        has_minlength = "minlength" in pw_block
        has_pattern = "pattern=" in pw_block
        if not (has_minlength or has_pattern):
            out.append(build_finding(
                url, "Login form lacks client-side password policy hints",
                "info", "A07",
                "Password input has no minlength/pattern attribute; verify server-side policy.",
                "CWE-521",
                "Enforce a strong password policy server-side (length, complexity, breach checks).",
            ))

        # Session cookie set before authentication (fixation risk).
        set_before = False
        if main is not None:
            for cookie in main.headers.get_list("set-cookie"):
                nm = cookie.split("=", 1)[0].strip().lower()
                if any(tok in nm for tok in ("session", "auth", "token", "sid", "jwt")):
                    set_before = True
                    break
        if set_before:
            out.append(build_finding(
                url, "Session identifier issued before authentication",
                "low", "A07",
                "A session/auth cookie is set on the unauthenticated login page; "
                "if it is not rotated at login this enables session fixation.",
                "CWE-384",
                "Regenerate the session identifier upon successful authentication.",
            ))

    return out


# ===========================================================================
# A08, Software and Data Integrity Failures
# ===========================================================================
async def check_a08(url: str, session) -> list[dict]:
    out: list[dict] = []
    main = await _get(session, url)
    body = _text(main)
    if not body:
        return out
    import re
    host = urlparse(url).hostname or ""

    def _external(src: str) -> bool:
        s = src.strip()
        if s.startswith("//"):
            s = "https:" + s
        if not (s.startswith("http://") or s.startswith("https://")):
            return False
        return (urlparse(s).hostname or "") != host

    for m in re.finditer(r'<script\b[^>]*>', body, re.IGNORECASE):
        tag = m.group(0)
        src_m = re.search(r'src=["\']([^"\']+)["\']', tag, re.IGNORECASE)
        if not src_m or not _external(src_m.group(1)):
            continue
        if "integrity=" not in tag.lower():
            out.append(build_finding(
                url, "External <script> without Subresource Integrity",
                "medium", "A08",
                f"<script src={src_m.group(1)!r}> has no integrity attribute.",
                "CWE-494",
                "Add a Subresource Integrity (integrity=) hash and crossorigin attribute to "
                "externally-hosted scripts, or self-host them.",
            ))

    for m in re.finditer(r'<link\b[^>]*>', body, re.IGNORECASE):
        tag = m.group(0)
        if "stylesheet" not in tag.lower():
            continue
        href_m = re.search(r'href=["\']([^"\']+)["\']', tag, re.IGNORECASE)
        if not href_m or not _external(href_m.group(1)):
            continue
        if "integrity=" not in tag.lower():
            out.append(build_finding(
                url, "External stylesheet without Subresource Integrity",
                "low", "A08",
                f"<link rel=stylesheet href={href_m.group(1)!r}> has no integrity attribute.",
                "CWE-494",
                "Add Subresource Integrity to externally-hosted stylesheets or self-host them.",
            ))
    return out


# ===========================================================================
# A09, Security Logging and Monitoring Failures (advisory, toggleable)
# ===========================================================================
async def check_a09(url: str, session) -> list[dict]:
    return [build_finding(
        url, "Logging & monitoring require manual review",
        "info", "A09",
        "External black-box testing cannot verify security logging or monitoring coverage. "
        "See the OWASP cheat sheet: "
        "https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html",
        "CWE-778",
        "Ensure authentication, access-control and server-side failures are logged with enough "
        "context, centralized, alerted on, and retained.",
    )]


# ===========================================================================
# A10, Server-Side Request Forgery
# ===========================================================================
async def check_a10(url: str, session) -> list[dict]:
    out: list[dict] = []
    qs = parse_qs(urlparse(url).query)
    url_like = [p for p in qs if p.lower() in ("url", "redirect", "target", "callback",
                                               "dest", "destination", "uri", "next", "u")]
    if not url_like:
        return out

    probes = [
        ("http://169.254.169.254/latest/meta-data/", ("ami-id", "instance-id", "iam/")),
        ("http://127.0.0.1:22", ("ssh-",)),
    ]
    p = urlparse(url)
    from urllib.parse import urlencode
    for param in url_like:
        for inject, indicators in probes:
            new_qs = {k: v[:] for k, v in qs.items()}
            new_qs[param] = [inject]
            test_url = f"{p.scheme}://{p.netloc}{p.path}?{urlencode(new_qs, doseq=True)}"
            r = await _get(session, test_url)
            body = _text(r).lower()
            hit = next((ind for ind in indicators if ind in body), None)
            if hit:
                sev = "critical" if "169.254" in inject else "high"
                out.append(build_finding(
                    url, f"SSRF via '{param}' parameter",
                    sev, "A10",
                    f"Injecting {inject} into '{param}' returned indicator {hit!r} in the response.",
                    "CWE-918",
                    "Validate and allow-list outbound URLs/hosts; block requests to link-local, "
                    "loopback and internal ranges; disable unused URL schemes.",
                ))
    return out


# ---------------------------------------------------------------------------
# Registry (ordered A01..A10)
# ---------------------------------------------------------------------------
CHECKS = {
    "A01": check_a01,
    "A02": check_a02,
    "A03": check_a03,
    "A04": check_a04,
    "A05": check_a05,
    "A06": check_a06,
    "A07": check_a07,
    "A08": check_a08,
    "A09": check_a09,
    "A10": check_a10,
}

CATEGORY_TITLES = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery",
}
