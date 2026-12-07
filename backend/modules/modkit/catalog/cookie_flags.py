"""config_audit/cookie_flags -- audit Set-Cookie security flags.

Inspects every ``Set-Cookie`` on the response and flags auth-looking cookies
(names containing session/auth/token/sid/jwt) that are missing ``Secure``,
``HttpOnly`` or ``SameSite``. Read-only: no cookie is ever sent back.
"""
from __future__ import annotations

from modules.modkit.base import Module, ModuleMeta, ModuleResult, Option

AUTH_NAMES = ("session", "auth", "token", "sid", "jwt", "csrf")


def _parse_cookie(raw: str) -> dict:
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip() if parts else ""
    attrs = {p.split("=", 1)[0].strip().lower() for p in parts[1:]}
    samesite = ""
    for p in parts[1:]:
        if p.lower().startswith("samesite"):
            _, _, samesite = p.partition("=")
            samesite = samesite.strip()
    return {
        "name": name,
        "secure": "secure" in attrs,
        "httponly": "httponly" in attrs,
        "samesite": samesite,
    }


class CookieFlags(Module):
    META = ModuleMeta(
        id="config_audit/cookie_flags",
        name="Cookie security flags",
        description="Inspect Set-Cookie headers; flag auth-looking cookies missing "
        "Secure / HttpOnly / SameSite.",
        kind="config_audit",
        references=["CWE-614", "CWE-1004", "CWE-1275"],
        severity="medium",
        options=[Option("URL", required=True, kind="url", description="Target URL")],
        authors=["recon-suite"],
    )

    async def run(self, ctx: "ModuleContext") -> ModuleResult:  # type: ignore[name-defined]
        url = ctx.opt("URL")
        resp = await ctx.http.get(url)
        # Preserve multiple Set-Cookie headers.
        raws = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else (
            [resp.headers["set-cookie"]] if "set-cookie" in resp.headers else []
        )
        cookies = [_parse_cookie(r) for r in raws]
        findings = []
        issues = []
        for c in cookies:
            is_auth = any(n in c["name"].lower() for n in AUTH_NAMES)
            missing = []
            if not c["secure"]:
                missing.append("Secure")
            if not c["httponly"]:
                missing.append("HttpOnly")
            if not c["samesite"]:
                missing.append("SameSite")
            if missing and is_auth:
                issues.append(f"{c['name']} missing {', '.join(missing)}")
                findings.append({
                    "source": "modkit", "target": url,
                    "title": f"Auth cookie {c['name']} missing {', '.join(missing)}",
                    "severity": "medium",
                    "evidence": str(c),
                })
        evidence = {
            "status_code": resp.status_code,
            "cookies": cookies,
            "issues": issues,
        }
        if issues:
            return ModuleResult(
                status="vulnerable",
                summary=f"{len(issues)} auth cookie issue(s): " + "; ".join(issues),
                evidence=evidence,
                findings=findings,
            )
        return ModuleResult(
            status="not_vulnerable",
            summary=f"No auth-cookie flag issues ({len(cookies)} cookie(s) seen)",
            evidence=evidence,
        )
