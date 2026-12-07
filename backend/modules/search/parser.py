"""Content extraction for the search index (stdlib only).

Every function here takes raw bytes fetched from a remote site and returns
plain data structures. Nothing is executed, rendered or interpreted: scripts
and styles are dropped, and the text that comes out is UNTRUSTED DATA.

PDF limitation: there is no PDF library in the dependency set, so
``extract_pdf`` is a best-effort reader. It inflates FlateDecode streams with
zlib and pulls the operands of the Tj / TJ / ' / " text operators, then falls
back to a ``strings``-style scan. It does not understand font encodings or
ToUnicode CMaps (PDFs using CID/subset fonts yield little or garbled text),
encrypted PDFs, or other stream filters (LZW, ASCII85, ...). Scanned PDFs have
no text layer at all. Document metadata (/Title, /Author, ...) is read when it
is stored as a plain literal string.
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
import zlib
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlsplit

MAX_TEXT_CHARS = 500_000          # cap on stored plaintext per page
MAX_LINKS = 5_000                 # cap on links kept per page
MAX_INFLATE = 20 * 1024 * 1024    # cap on a single inflated PDF stream

_WS_RE = re.compile(r"\s+")
_SKIP_TEXT_TAGS = {"script", "style", "noscript", "template", "svg"}
_BLOCK_TAGS = {
    "p", "div", "br", "li", "ul", "ol", "tr", "td", "th", "table", "section",
    "article", "header", "footer", "nav", "aside", "main", "h1", "h2", "h3",
    "h4", "h5", "h6", "pre", "blockquote", "form", "option", "dt", "dd",
}
_RESOURCE_ATTRS = {
    "img": "src", "script": "src", "iframe": "src", "source": "src",
    "video": "src", "audio": "src", "embed": "src", "link": "href",
}


# ---------------------------------------------------------------------------
# Text normalisation + hashing
# ---------------------------------------------------------------------------
def normalize_text(text: str) -> str:
    """Collapse whitespace and strip control / format characters."""
    if not text:
        return ""
    cleaned = []
    for ch in text:
        if ch in "\t\n\r\f\v ":
            cleaned.append(" ")
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Cs", "Co", "Cn"):
            # control chars, zero-width / bidi format chars, surrogates, ...
            cleaned.append(" " if cat == "Cc" else "")
            continue
        cleaned.append(ch)
    out = _WS_RE.sub(" ", "".join(cleaned)).strip()
    return out[:MAX_TEXT_CHARS]


def content_hash(text: str) -> str:
    """``sha256:<hex>`` of the normalised text. Stable across whitespace noise."""
    digest = hashlib.sha256(normalize_text(text).encode("utf-8")).hexdigest()
    return "sha256:" + digest


def decode_bytes(data: bytes, charset: Optional[str] = None) -> str:
    """Decode with the declared charset, then utf-8, never raising."""
    if not data:
        return ""
    if data[:3] == b"\xef\xbb\xbf":
        return data[3:].decode("utf-8", "replace")
    for enc in (charset, "utf-8"):
        if not enc:
            continue
        try:
            return data.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return data.decode("latin-1", "replace")


def charset_from_content_type(content_type: Optional[str]) -> Optional[str]:
    if not content_type:
        return None
    m = re.search(r"charset\s*=\s*[\"']?([\w.:-]+)", content_type, re.I)
    return m.group(1) if m else None


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------
class _Extractor(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.title_parts: List[str] = []
        self.text_parts: List[str] = []
        self.links: List[dict] = []
        self.meta: Dict[str, str] = {}
        self.forms: List[dict] = []
        self._skip_depth = 0
        self._in_title = False
        self._anchor: Optional[dict] = None
        self._form: Optional[dict] = None

    # -- helpers -----------------------------------------------------------
    def _abs(self, href: Optional[str]) -> Optional[str]:
        if not href:
            return None
        href = href.strip()
        if not href or href.startswith("#"):
            return None
        try:
            absolute = urljoin(self.base_url, href)
            scheme = urlsplit(absolute).scheme.lower()
        except ValueError:
            return None
        if scheme not in ("http", "https"):
            return None  # javascript:, mailto:, data:, tel:, ...
        return absolute

    def _add_link(self, link: dict) -> None:
        if len(self.links) < MAX_LINKS:
            self.links.append(link)

    # -- parser callbacks --------------------------------------------------
    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag in _SKIP_TEXT_TAGS:
            self._skip_depth += 1
        if tag == "title":
            self._in_title = True
        elif tag == "base" and a.get("href"):
            try:
                self.base_url = urljoin(self.base_url, a["href"].strip())
            except ValueError:
                pass
        elif tag == "meta":
            key = (a.get("name") or a.get("property") or a.get("http-equiv") or "").strip().lower()
            if a.get("charset"):
                self.meta["charset"] = a["charset"].strip()[:40]
            if key and "content" in a and len(self.meta) < 60:
                self.meta[key[:80]] = normalize_text(a["content"])[:500]
        elif tag == "html" and a.get("lang"):
            self.meta["lang"] = a["lang"].strip()[:20]
        elif tag == "a":
            url = self._abs(a.get("href"))
            if url:
                self._anchor = {"url": url, "anchor_text": "", "kind": "link",
                                "nofollow": "nofollow" in a.get("rel", "").lower()}
        elif tag == "form":
            action = a.get("action", "").strip()
            try:
                action_url = urljoin(self.base_url, action) if action else self.base_url
            except ValueError:
                action_url = self.base_url
            self._form = {"action": action_url, "method": (a.get("method") or "get").lower(),
                          "inputs": [], "has_password": False}
        elif tag in ("input", "select", "textarea", "button") and self._form is not None:
            itype = (a.get("type") or ("text" if tag == "input" else tag)).lower()
            # Field names and types only. Values are never kept: hidden inputs
            # routinely carry CSRF tokens and other per-session secrets.
            if len(self._form["inputs"]) < 100:
                self._form["inputs"].append({"name": a.get("name", "")[:100], "type": itype[:30]})
            if itype == "password":
                self._form["has_password"] = True

        if tag in _RESOURCE_ATTRS:
            rel = a.get("rel", "").lower()
            if tag == "link" and "canonical" in rel and a.get("href"):
                canon = self._abs(a.get("href"))
                if canon:
                    self.meta["canonical"] = canon
            elif tag == "link" and "alternate" in rel:
                pass
            else:
                url = self._abs(a.get(_RESOURCE_ATTRS[tag]))
                if url:
                    self._add_link({"url": url, "anchor_text": a.get("alt", "")[:200],
                                    "kind": "resource", "nofollow": False})
        if tag in _BLOCK_TAGS:
            self.text_parts.append("\n")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag in _SKIP_TEXT_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)

    def handle_endtag(self, tag):
        if tag in _SKIP_TEXT_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)
        if tag == "title":
            self._in_title = False
        elif tag == "a" and self._anchor is not None:
            self._anchor["anchor_text"] = normalize_text(self._anchor["anchor_text"])[:200]
            self._add_link(self._anchor)
            self._anchor = None
        elif tag == "form" and self._form is not None:
            if len(self.forms) < 50:
                self.forms.append(self._form)
            self._form = None
        if tag in _BLOCK_TAGS:
            self.text_parts.append("\n")

    def handle_data(self, data):
        if self._in_title:
            self.title_parts.append(data)
            return
        if self._skip_depth:
            return
        self.text_parts.append(data)
        if self._anchor is not None and len(self._anchor["anchor_text"]) < 400:
            self._anchor["anchor_text"] += data

    def close(self):
        super().close()
        if self._anchor is not None:      # unclosed <a>
            self._anchor["anchor_text"] = normalize_text(self._anchor["anchor_text"])[:200]
            self._add_link(self._anchor)
            self._anchor = None
        if self._form is not None:        # unclosed <form>
            self.forms.append(self._form)
            self._form = None


def extract_html(html_bytes: bytes, url: str, charset: Optional[str] = None) -> dict:
    """Parse HTML into ``{"title", "text", "links", "meta", "forms"}``.

    ``links`` is a list of ``{"url", "anchor_text", "kind", "nofollow"}`` where
    kind is ``"link"`` (an ``<a href>``) or ``"resource"`` (img/script/css/...).
    URLs are absolute; non-http(s) schemes are dropped.
    """
    if charset is None:
        m = re.search(rb"<meta[^>]+charset\s*=\s*[\"']?([\w.:-]+)", html_bytes[:4096], re.I)
        if m:
            charset = m.group(1).decode("ascii", "replace")
    text = decode_bytes(html_bytes, charset)
    parser = _Extractor(url)
    try:
        parser.feed(text)
        parser.close()
    except Exception:  # noqa: BLE001 - malformed markup must never break a crawl
        pass
    return {
        "title": normalize_text("".join(parser.title_parts))[:300],
        "text": normalize_text("".join(parser.text_parts)),
        "links": parser.links,
        "meta": parser.meta,
        "forms": parser.forms,
    }


# ---------------------------------------------------------------------------
# PDF (best effort, see module docstring)
# ---------------------------------------------------------------------------
_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\n?endstream", re.S)
_PDF_TEXT_OP_RE = re.compile(
    rb"\((?P<lit>(?:\\.|[^\\()])*)\)\s*(?:Tj|'|\")"      # (text) Tj
    rb"|\[(?P<arr>(?:\\.|[^\]\\])*)\]\s*TJ",             # [(te) -20 (xt)] TJ
    re.S,
)
_PDF_LIT_RE = re.compile(rb"\((?P<lit>(?:\\.|[^\\()])*)\)", re.S)
_PDF_INFO_RE = re.compile(
    rb"/(Title|Author|Subject|Keywords|Creator|Producer|CreationDate|ModDate)\s*"
    rb"\((?P<val>(?:\\.|[^\\()])*)\)", re.S)
_PDF_ESCAPES = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f",
                b"(": b"(", b")": b")", b"\\": b"\\"}


def _pdf_unescape(raw: bytes) -> str:
    def repl(m):
        body = m.group(1)
        if body[:1].isdigit():
            return bytes([int(body, 8) & 0xFF])
        if body in (b"\n", b"\r", b"\r\n"):
            return b""
        return _PDF_ESCAPES.get(body, body)

    data = re.sub(rb"\\([0-7]{1,3}|\r\n|.)", repl, raw, flags=re.S)
    if data[:2] == b"\xfe\xff":
        return data[2:].decode("utf-16-be", "replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1", "replace")


def _pdf_text_from_content(content: bytes) -> List[str]:
    out = []
    for m in _PDF_TEXT_OP_RE.finditer(content):
        if m.group("lit") is not None:
            out.append(_pdf_unescape(m.group("lit")))
        else:
            out.append("".join(_pdf_unescape(x.group("lit"))
                               for x in _PDF_LIT_RE.finditer(m.group("arr"))))
    return out


def _strings(data: bytes, min_len: int = 5) -> List[str]:
    return [m.group().decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data)]


def extract_pdf(pdf_bytes: bytes) -> dict:
    """Best-effort PDF text + metadata extraction. See the module docstring."""
    metadata: Dict[str, Any] = {}
    for m in _PDF_INFO_RE.finditer(pdf_bytes):
        key = m.group(1).decode("ascii").lower()
        metadata.setdefault(key, normalize_text(_pdf_unescape(m.group("val")))[:300])
    m = re.match(rb"%PDF-(\d\.\d)", pdf_bytes[:16])
    if m:
        metadata["pdf_version"] = m.group(1).decode("ascii")
    metadata["pages"] = len(re.findall(rb"/Type\s*/Page(?![s\w])", pdf_bytes)) or None
    metadata["encrypted"] = b"/Encrypt" in pdf_bytes

    chunks: List[str] = []
    for sm in _PDF_STREAM_RE.finditer(pdf_bytes):
        raw = sm.group(1)
        data = raw
        try:
            d = zlib.decompressobj()
            data = d.decompress(raw, MAX_INFLATE)
        except zlib.error:
            data = raw  # not Flate: maybe an uncompressed content stream
        if b"BT" in data and (b"Tj" in data or b"TJ" in data):
            chunks.extend(_pdf_text_from_content(data))
    method = "text_operators"
    if not chunks:
        # No decodable content streams: scan the stream-less body for readable
        # runs, like strings(1). Noisy, but better than an empty record.
        body = _PDF_STREAM_RE.sub(b" ", pdf_bytes)
        chunks = [s for s in _strings(body)
                  if not re.match(r"^\s*(\d+ \d+ (obj|R)|endobj|xref|trailer|startxref|%%EOF|<<|>>|/)", s)]
        method = "strings_fallback"
    metadata["extraction_method"] = method
    text = normalize_text(" ".join(chunks))
    return {"title": metadata.get("title", ""), "text": text,
            "metadata": {k: v for k, v in metadata.items() if v not in (None, "")}}


# ---------------------------------------------------------------------------
# JSON / plain text
# ---------------------------------------------------------------------------
def _flatten_json(value: Any, out: List[str], depth: int = 0, budget: Optional[List[int]] = None) -> None:
    if budget is None:
        budget = [20_000]
    if budget[0] <= 0 or depth > 12:
        return
    if isinstance(value, dict):
        for k, v in value.items():
            budget[0] -= 1
            out.append(str(k))
            _flatten_json(v, out, depth + 1, budget)
    elif isinstance(value, list):
        for v in value:
            _flatten_json(v, out, depth + 1, budget)
    elif value is not None:
        budget[0] -= 1
        out.append(str(value))


def extract_json(data: bytes, charset: Optional[str] = None) -> dict:
    """Flatten JSON keys + scalar values into searchable text."""
    raw = decode_bytes(data, charset)
    metadata: Dict[str, Any] = {}
    try:
        obj = json.loads(raw)
    except (ValueError, RecursionError):
        return {"text": normalize_text(raw), "metadata": {"json_valid": False}}
    metadata["json_valid"] = True
    metadata["json_type"] = type(obj).__name__
    title = ""
    if isinstance(obj, dict):
        metadata["top_level_keys"] = [str(k)[:80] for k in list(obj)[:50]]
        if "openapi" in obj or "swagger" in obj:
            metadata["api_spec"] = "openapi " + str(obj.get("openapi") or obj.get("swagger"))[:20]
            info = obj.get("info")
            if isinstance(info, dict):
                title = str(info.get("title") or "")[:300]
            if isinstance(obj.get("paths"), dict):
                metadata["api_paths"] = [str(p)[:200] for p in list(obj["paths"])[:200]]
    elif isinstance(obj, list):
        metadata["items"] = len(obj)
    parts: List[str] = []
    _flatten_json(obj, parts)
    return {"title": normalize_text(title), "text": normalize_text(" ".join(parts)), "metadata": metadata}


def extract_plain(data: bytes, charset: Optional[str] = None) -> dict:
    return {"text": normalize_text(decode_bytes(data, charset))}
