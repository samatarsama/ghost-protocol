"""curl import / export for the Repeater.

``curl_to_request`` turns a ``curl`` command line into a request dict; it never
shells out -- it tokenises with a small quote-aware scanner and walks the tokens
with a flag table. ``request_to_curl`` emits a one-line, safely single-quoted
curl command.

Supported import flags: ``-X/--request``, ``-H/--header``, ``-d/--data/
--data-ascii/--data-binary``, ``--data-raw``, ``--data-urlencode``, ``-F/--form``,
``-b/--cookie``, ``-A/--user-agent``, ``-e/--referer``, ``-u/--user`` (basic auth),
plus boolean flags like ``-k/--insecure``, ``-L/--location``, ``-s/--silent``
that carry no request content. Anything else is reported in ``warnings``.
"""
from __future__ import annotations

import base64
from typing import Any, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Tokeniser: splits a shell-ish command line honouring ' and " quoting, the
# backslash line-continuation, and $'...' / $"..." (the $ is just dropped).
# ---------------------------------------------------------------------------
def _tokenize(s: str) -> List[str]:
    tokens: List[str] = []
    buf: List[str] = []
    i, n = 0, len(s)
    in_tok = False

    def flush():
        nonlocal in_tok
        if in_tok:
            tokens.append("".join(buf))
            buf.clear()
        in_tok = False

    while i < n:
        c = s[i]
        # $'...' or $"..." -> drop the leading $, keep the quote handling
        if c == "$" and i + 1 < n and s[i + 1] in ("'", '"'):
            i += 1
            continue
        if c in (" ", "\t", "\n", "\r"):
            flush()
            i += 1
            continue
        if c == "\\" and i + 1 < n and s[i + 1] == "\n":  # line continuation
            i += 2
            continue
        if c == "\\" and i + 1 < n:  # escaped char outside quotes
            buf.append(s[i + 1])
            in_tok = True
            i += 2
            continue
        if c == "'":
            in_tok = True
            i += 1
            while i < n and s[i] != "'":
                buf.append(s[i])
                i += 1
            i += 1  # closing quote
            continue
        if c == '"':
            in_tok = True
            i += 1
            while i < n and s[i] != '"':
                if s[i] == "\\" and i + 1 < n and s[i + 1] in ('"', "\\", "$", "`"):
                    buf.append(s[i + 1])
                    i += 2
                    continue
                buf.append(s[i])
                i += 1
            i += 1  # closing quote
            continue
        buf.append(c)
        in_tok = True
        i += 1
    flush()
    return tokens


def _strip_shell_vars(value: str) -> str:
    """Drop a leading ``$`` from ``$VAR`` / ``${VAR}`` style tokens so a copied
    command with env vars still imports cleanly (value becomes the bare name)."""
    if value.startswith("${") and value.endswith("}"):
        return value[2:-1]
    if value.startswith("$") and len(value) > 1 and (value[1].isalpha() or value[1] == "_"):
        return value[1:]
    return value


# Flags that take a value we care about -> canonical handler key.
_VALUE_FLAGS = {
    "-X": "method", "--request": "method",
    "-H": "header", "--header": "header",
    "-d": "data", "--data": "data", "--data-ascii": "data", "--data-binary": "data",
    "--data-raw": "data-raw",
    "--data-urlencode": "data-urlencode",
    "-F": "form", "--form": "form",
    "-b": "cookie", "--cookie": "cookie",
    "-A": "user-agent", "--user-agent": "user-agent",
    "-e": "referer", "--referer": "referer",
    "-u": "user", "--user": "user",
}
# Boolean flags carrying no request content (silently accepted).
_BOOL_FLAGS = {
    "-k", "--insecure", "-L", "--location", "-s", "--silent", "-v", "--verbose",
    "-i", "--include", "-g", "--globoff", "--compressed", "-S", "--show-error",
    "-f", "--fail", "-#", "--progress-bar", "-O", "--remote-name",
}


def curl_to_request(curl_str: str) -> Dict[str, Any]:
    """Parse a curl command into a request dict (not saved).

    Returns the usual request shape plus a ``warnings`` list for flags that
    could not be mapped. Method defaults to GET, or POST when a body flag was
    given without an explicit ``-X``.
    """
    warnings: List[str] = []
    tokens = _tokenize(curl_str or "")
    if tokens and tokens[0] == "curl":
        tokens = tokens[1:]

    method: Optional[str] = None
    url: Optional[str] = None
    headers: List[List[str]] = []
    data_parts: List[str] = []
    form_parts: List[Tuple[str, str]] = []
    cookies: List[str] = []
    user_agent: Optional[str] = None
    referer: Optional[str] = None
    basic_user: Optional[str] = None
    saw_body = False

    def set_header(name: str, value: str):
        for h in headers:
            if h[0].lower() == name.lower():
                h[1] = value
                return
        headers.append([name, value])

    i, n = 0, len(tokens)
    while i < n:
        tok = tokens[i]
        # --flag=value form
        eq_key, eq_val = None, None
        if tok.startswith("--") and "=" in tok:
            eq_key, eq_val = tok.split("=", 1)

        key = eq_key or tok
        if key in _VALUE_FLAGS:
            handler = _VALUE_FLAGS[key]
            if eq_val is not None:
                value = eq_val
            else:
                i += 1
                if i >= n:
                    warnings.append(f"flag {key} had no value")
                    break
                value = tokens[i]
            value = _strip_shell_vars(value)
            if handler == "method":
                method = value.upper()
            elif handler == "header":
                hn, _, hv = value.partition(":")
                set_header(hn.strip(), hv.strip())
            elif handler in ("data", "data-raw"):
                data_parts.append(value)
                saw_body = True
            elif handler == "data-urlencode":
                # name=value -> url-encode the value part only; bare -> encode all
                from urllib.parse import quote_plus
                if "=" in value:
                    nm, _, val = value.partition("=")
                    data_parts.append(f"{nm}={quote_plus(val)}")
                else:
                    data_parts.append(quote_plus(value))
                saw_body = True
            elif handler == "form":
                fn, _, fv = value.partition("=")
                form_parts.append((fn, fv))
                saw_body = True
            elif handler == "cookie":
                cookies.append(value)
            elif handler == "user-agent":
                user_agent = value
            elif handler == "referer":
                referer = value
            elif handler == "user":
                basic_user = value
            i += 1
            continue

        if tok in _BOOL_FLAGS:
            i += 1
            continue
        if tok.startswith("-") and tok not in ("-",):
            # Unknown flag. Skip a following value if it does not look like a URL.
            warnings.append(f"unsupported flag ignored: {tok}")
            i += 1
            continue

        # positional -> the URL (first one wins; extra ones warn)
        cand = _strip_shell_vars(tok)
        if url is None:
            url = cand
        else:
            warnings.append(f"extra positional argument ignored: {cand}")
        i += 1

    # derived headers
    if cookies:
        set_header("Cookie", "; ".join(cookies))
    if user_agent:
        set_header("User-Agent", user_agent)
    if referer:
        set_header("Referer", referer)
    if basic_user is not None:
        token = base64.b64encode(basic_user.encode("utf-8")).decode("ascii")
        set_header("Authorization", f"Basic {token}")

    # body
    body: Optional[str] = None
    content_type: Optional[str] = None
    if form_parts:
        body = "&".join(f"{k}={v}" for k, v in form_parts)
        content_type = "multipart/form-data"
        warnings.append("-F/--form imported as urlencoded text; multipart boundaries are not reconstructed")
    elif data_parts:
        body = "&".join(data_parts)
        if not any(h[0].lower() == "content-type" for h in headers):
            content_type = "application/x-www-form-urlencoded"

    if method is None:
        method = "POST" if saw_body else "GET"

    return {
        "method": method,
        "url": url or "",
        "headers": headers,
        "body": body,
        "content_type": content_type,
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------
def _sq(value: str) -> str:
    """Single-quote a shell argument (robust: close, escaped-quote, reopen)."""
    s = "" if value is None else str(value)
    return "'" + s.replace("'", "'\\''") + "'"


def request_to_curl(req_dict: Dict[str, Any]) -> str:
    """Emit a one-line curl command for a request dict."""
    from . import store  # local import avoids a cycle at module load

    req = store.normalize_request(req_dict or {})
    parts: List[str] = ["curl"]
    method = req["method"]
    if method and method != "GET":
        parts += ["-X", method]
    for k, v in req["headers"]:
        parts += ["-H", _sq(f"{k}: {v}")]
    # explicit content-type override that isn't already a header
    ct = req["content_type"]
    if ct and not any(k.lower() == "content-type" for k, _ in req["headers"]):
        parts += ["-H", _sq(f"Content-Type: {ct}")]
    if req["body"]:
        parts += ["--data-raw", _sq(req["body"])]
    parts.append(_sq(req["url"]))
    return " ".join(parts)
