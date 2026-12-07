#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
export.py - render findings + marks as JSON, Markdown or standalone HTML.

Only the standard library is used. The HTML export reads templates/report.html
and fills in two slots: the <body> content and the generated-at stamp. A tiny
Markdown renderer (md_to_html) turns a mark's plan into HTML; it is deliberately
small - headings, lists, bold/italic/code, links, paragraphs - enough for a
hand-written or AI-written attack plan, and it escapes everything first so a
plan can never inject markup.

Each exporter takes two lists of plain dicts:

    findings : as store.list_findings returns them
    marks    : as marking.list_marks returns them (each with a `finding` key)
"""

from __future__ import annotations

import html
import json
import os
import re
from datetime import datetime, timezone
from typing import Dict, List, Optional

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
PRIORITY_ORDER = {"urgent": 0, "high": 1, "medium": 2, "low": 3}
SEVERITIES = ["critical", "high", "medium", "low", "info"]

_TEMPLATE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "templates", "report.html")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------
# Helpers shared across exporters
# --------------------------------------------------------------------------

def _sev_key(rec: dict) -> int:
    return SEVERITY_ORDER.get(rec.get("severity", "info"), 99)


def _group_by_target(findings: List[dict]) -> Dict[str, List[dict]]:
    groups: Dict[str, List[dict]] = {}
    for f in findings:
        groups.setdefault(f.get("target", "(unknown)"), []).append(f)
    for rows in groups.values():
        rows.sort(key=_sev_key)
    return dict(sorted(groups.items()))


def _severity_counts(findings: List[dict]) -> Dict[str, int]:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        sev = f.get("severity", "info")
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def _slug(text: str) -> str:
    return "t-" + re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")


# --------------------------------------------------------------------------
# Minimal, safe Markdown -> HTML (for mark plans)
# --------------------------------------------------------------------------

def _inline_md(text: str) -> str:
    """Escape, then apply inline markdown (code, bold, italic, links)."""
    out = html.escape(text, quote=False)
    out = re.sub(r"`([^`]+)`", r"<code>\1</code>", out)
    out = re.sub(r"\[([^\]]+)\]\((https?://[^\s)]+)\)",
                 r'<a href="\2" rel="noopener noreferrer">\1</a>', out)
    out = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", out)
    out = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", out)
    return out


def md_to_html(text: str) -> str:
    """Render a small subset of Markdown to HTML. Input is escaped first."""
    if not text:
        return ""
    lines = str(text).replace("\r\n", "\n").split("\n")
    html_parts: List[str] = []
    para: List[str] = []
    list_items: List[str] = []

    def flush_para():
        if para:
            html_parts.append("<p>" + _inline_md(" ".join(para)) + "</p>")
            para.clear()

    def flush_list():
        if list_items:
            html_parts.append("<ul>" + "".join(
                "<li>" + _inline_md(li) + "</li>" for li in list_items) + "</ul>")
            list_items.clear()

    for raw in lines:
        line = raw.rstrip()
        stripped = line.strip()
        heading = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        bullet = re.match(r"^[-*+]\s+(.*)$", stripped)
        if heading:
            flush_para()
            flush_list()
            level = min(len(heading.group(1)) + 2, 6)  # start at <h3>
            html_parts.append(f"<h{level}>{_inline_md(heading.group(2))}</h{level}>")
        elif bullet:
            flush_para()
            list_items.append(bullet.group(1))
        elif not stripped:
            flush_para()
            flush_list()
        else:
            flush_list()
            para.append(stripped)
    flush_para()
    flush_list()
    return "\n".join(html_parts)


# --------------------------------------------------------------------------
# JSON
# --------------------------------------------------------------------------

def export_json(findings: List[dict], marks: List[dict]) -> str:
    """Pretty-printed JSON with the full data and a small summary header."""
    doc = {
        "generated_at": _now_iso(),
        "summary": {
            "total_findings": len(findings),
            "severity_counts": _severity_counts(findings),
            "marked_count": len(marks),
            "targets": sorted({f.get("target", "") for f in findings}),
        },
        "findings": findings,
        "marks": marks,
    }
    return json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=False)


# --------------------------------------------------------------------------
# Markdown
# --------------------------------------------------------------------------

def export_markdown(findings: List[dict], marks: List[dict]) -> str:
    """A Markdown report: summary, a marked-items section, then per-target."""
    counts = _severity_counts(findings)
    lines: List[str] = []
    lines.append("# Recon Report")
    lines.append("")
    lines.append(f"_Generated {_now_iso()}_")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(f"- Total findings: **{len(findings)}**")
    for sev in SEVERITIES:
        if counts.get(sev):
            lines.append(f"- {sev.capitalize()}: {counts[sev]}")
    lines.append(f"- Marked for deep testing: **{len(marks)}**")
    lines.append(f"- Unique targets: {len({f.get('target', '') for f in findings})}")
    lines.append("")

    if marks:
        lines.append("## Marked for Deeper Testing")
        lines.append("")
        for m in marks:
            fnd = m.get("finding") or {}
            title = fnd.get("title", "(finding removed)")
            lines.append(f"### [{m.get('priority', 'medium').upper()}] {title}")
            lines.append("")
            lines.append(f"- Target: `{fnd.get('target', '?')}`  ")
            lines.append(f"- Source: `{fnd.get('source', '?')}`  ")
            lines.append(f"- Severity: `{fnd.get('severity', '?')}`  ")
            lines.append(f"- Status: `{m.get('status', 'open')}`")
            if m.get("reason"):
                lines.append("")
                lines.append(f"**Reason:** {m['reason']}")
            if m.get("plan"):
                lines.append("")
                lines.append("**Attack plan:**")
                lines.append("")
                lines.append(m["plan"])
            notes = m.get("notes") or []
            if notes:
                lines.append("")
                lines.append("**Notes:**")
                lines.append("")
                for n in notes:
                    lines.append(f"- _{n.get('at', '')}_, {n.get('text', '')}")
            lines.append("")

    lines.append("## Findings by Target")
    lines.append("")
    groups = _group_by_target(findings)
    if not groups:
        lines.append("_No findings._")
    for target, rows in groups.items():
        lines.append(f"### {target}")
        lines.append("")
        for f in rows:
            lines.append(f"#### [{f.get('severity', 'info').upper()}] {f.get('title', '')}")
            lines.append("")
            lines.append(f"- Source: `{f.get('source', '?')}`  ")
            lines.append(f"- Detected: {f.get('detected_at', '?')}  ")
            lines.append(f"- Seen: {f.get('seen_count', 1)}×")
            if f.get("payload"):
                lines.append("")
                lines.append(f"Payload:\n\n```\n{f['payload']}\n```")
            if f.get("evidence"):
                lines.append("")
                lines.append(f"Evidence: {f['evidence']}")
            if f.get("response_snippet"):
                lines.append("")
                lines.append(f"Response:\n\n```\n{f['response_snippet']}\n```")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# --------------------------------------------------------------------------
# HTML
# --------------------------------------------------------------------------

_SEV_BADGE = {
    "critical": "#ff4d6d", "high": "#ff8c42", "medium": "#ffd23f",
    "low": "#4dabf7", "info": "#868e96",
}


def _e(text) -> str:
    return html.escape(str(text if text is not None else ""), quote=True)


def _finding_card_html(f: dict) -> str:
    sev = f.get("severity", "info")
    color = _SEV_BADGE.get(sev, "#868e96")
    parts = [f'<div class="finding sev-{_e(sev)}">']
    parts.append(
        f'<div class="fhead"><span class="badge" style="background:{color}">'
        f'{_e(sev.upper())}</span> <span class="ftitle">{_e(f.get("title", ""))}</span>'
        f'<span class="src">{_e(f.get("source", ""))}</span></div>'
    )
    parts.append('<div class="fmeta">')
    parts.append(f'<span>target: <code>{_e(f.get("target", ""))}</code></span>')
    parts.append(f'<span>detected: {_e(f.get("detected_at", ""))}</span>')
    parts.append(f'<span>seen: {_e(f.get("seen_count", 1))}×</span>')
    parts.append("</div>")
    if f.get("payload"):
        parts.append(f'<div class="kv"><span>payload</span><pre>{_e(f["payload"])}</pre></div>')
    if f.get("evidence"):
        parts.append(f'<div class="kv"><span>evidence</span><pre>{_e(f["evidence"])}</pre></div>')
    if f.get("response_snippet"):
        parts.append(f'<div class="kv"><span>response</span><pre>{_e(f["response_snippet"])}</pre></div>')
    parts.append("</div>")
    return "".join(parts)


def _mark_card_html(m: dict) -> str:
    fnd = m.get("finding") or {}
    sev = fnd.get("severity", "info")
    color = _SEV_BADGE.get(sev, "#868e96")
    parts = ['<div class="mark">']
    parts.append(
        '<div class="mhead"><span class="deep">DEEP TEST</span> '
        f'<span class="badge" style="background:{color}">{_e(sev.upper())}</span> '
        f'<span class="prio prio-{_e(m.get("priority", "medium"))}">'
        f'{_e(m.get("priority", "medium").upper())}</span> '
        f'<span class="ftitle">{_e(fnd.get("title", "(finding removed)"))}</span>'
        f'<span class="status">{_e(m.get("status", "open"))}</span></div>'
    )
    parts.append('<div class="fmeta">')
    parts.append(f'<span>target: <code>{_e(fnd.get("target", "?"))}</code></span>')
    parts.append(f'<span>source: {_e(fnd.get("source", "?"))}</span></div>')
    if m.get("reason"):
        parts.append(f'<div class="kv"><span>reason</span><div>{_e(m["reason"])}</div></div>')
    if m.get("plan"):
        parts.append(f'<div class="plan"><h4>Attack plan</h4>{md_to_html(m["plan"])}</div>')
    notes = m.get("notes") or []
    if notes:
        parts.append('<div class="notes"><h4>Notes</h4><ul>')
        for n in notes:
            parts.append(f'<li><time>{_e(n.get("at", ""))}</time> {_e(n.get("text", ""))}</li>')
        parts.append("</ul></div>")
    parts.append("</div>")
    return "".join(parts)


def _build_body(findings: List[dict], marks: List[dict]) -> str:
    counts = _severity_counts(findings)
    groups = _group_by_target(findings)

    # Summary header
    chips = "".join(
        f'<span class="chip" style="border-color:{_SEV_BADGE[s]}">'
        f'<b style="color:{_SEV_BADGE[s]}">{counts.get(s, 0)}</b> {s}</span>'
        for s in SEVERITIES
    )
    body = ['<header class="summary">']
    body.append("<h1>Recon Report</h1>")
    body.append(f'<p class="gen">Generated {_e(_now_iso())}</p>')
    body.append(f'<div class="chips">{chips}'
                f'<span class="chip marked"><b>{len(marks)}</b> marked</span>'
                f'<span class="chip"><b>{len(groups)}</b> targets</span></div>')
    body.append("</header>")

    # Sidebar TOC
    toc = ['<nav class="toc"><h2>Contents</h2><ul>']
    if marks:
        toc.append('<li><a href="#marked">Marked (deep test)</a></li>')
    for target in groups:
        toc.append(f'<li><a href="#{_slug(target)}">{_e(target)}</a></li>')
    toc.append("</ul></nav>")

    main = ['<main>']
    if marks:
        main.append('<section id="marked"><h2>Marked for Deeper Testing</h2>')
        for m in marks:
            main.append(_mark_card_html(m))
        main.append("</section>")

    for target, rows in groups.items():
        main.append(f'<section id="{_slug(target)}" class="target">')
        main.append(f'<h2>{_e(target)} <span class="count">{len(rows)}</span></h2>')
        main.append('<details open><summary>findings</summary>')
        for f in rows:
            main.append(_finding_card_html(f))
        main.append("</details></section>")
    if not groups:
        main.append("<p><em>No findings.</em></p>")
    main.append("</main>")

    return "".join(body) + '<div class="layout">' + "".join(toc) + "".join(main) + "</div>"


def export_html(findings: List[dict], marks: List[dict]) -> str:
    """Standalone dark-mode HTML report, built from templates/report.html."""
    with open(_TEMPLATE, "r", encoding="utf-8") as fh:
        template = fh.read()
    body = _build_body(findings, marks)
    return (template
            .replace("{{GENERATED_AT}}", _e(_now_iso()))
            .replace("{{BODY}}", body))
