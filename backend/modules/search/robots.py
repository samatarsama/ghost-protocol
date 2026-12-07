"""robots.txt fetching, parsing and caching (1 hour TTL, in memory).

Semantics follow RFC 9309:
  * the most specific matching user-agent group wins, ``*`` is the fallback;
  * within a group the longest matching Allow/Disallow rule wins, Allow on a tie;
  * ``*`` wildcards and a trailing ``$`` anchor are supported;
  * a 4xx answer for /robots.txt means "no restrictions";
  * a 5xx answer or a network failure means "assume everything is disallowed".

``Crawl-delay`` (non-standard but widely used) is exposed via ``crawl_delay``.
"""
from __future__ import annotations

import re
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

CACHE_TTL = 3600.0
MAX_ROBOTS_BYTES = 512 * 1024


def _pattern_to_regex(pattern: str) -> "re.Pattern[str]":
    anchored = pattern.endswith("$")
    if anchored:
        pattern = pattern[:-1]
    body = ".*".join(re.escape(part) for part in pattern.split("*"))
    return re.compile("^" + body + ("$" if anchored else ""))


class RobotsRules:
    """Parsed robots.txt for one origin."""

    def __init__(self, text: str = "", *, allow_all: bool = False, disallow_all: bool = False):
        self.allow_all = allow_all
        self.disallow_all = disallow_all
        self.groups: Dict[str, dict] = {}     # agent token -> {"rules": [...], "delay": float|None}
        self.sitemaps: List[str] = []
        if text and not (allow_all or disallow_all):
            self._parse(text)

    def _parse(self, text: str) -> None:
        agents: List[str] = []
        in_rules = False
        for raw in text.splitlines()[:5000]:
            line = raw.split("#", 1)[0].strip()
            if not line or ":" not in line:
                continue
            field, _, value = line.partition(":")
            field, value = field.strip().lower(), value.strip()
            if field == "user-agent":
                if in_rules:
                    agents, in_rules = [], False
                agents.append(value.lower())
                self.groups.setdefault(value.lower(), {"rules": [], "delay": None})
            elif field in ("allow", "disallow"):
                in_rules = True
                if not value:
                    continue          # "Disallow:" (empty) allows everything
                for agent in agents:
                    self.groups[agent]["rules"].append(
                        (field == "allow", value, _pattern_to_regex(value)))
            elif field == "crawl-delay":
                in_rules = True
                try:
                    delay = float(value)
                except ValueError:
                    continue
                if delay >= 0:
                    for agent in agents:
                        self.groups[agent]["delay"] = delay
            elif field == "sitemap":
                if value.lower().startswith(("http://", "https://")) and len(self.sitemaps) < 20:
                    self.sitemaps.append(value)

    def _group(self, user_agent: str) -> Optional[dict]:
        ua = (user_agent or "").lower()
        product = re.split(r"[/\s(]", ua, maxsplit=1)[0]
        best = None
        for agent, group in self.groups.items():
            if agent != "*" and agent and (agent == product or agent in ua):
                if best is None or len(agent) > len(best[0]):
                    best = (agent, group)
        if best:
            return best[1]
        return self.groups.get("*")

    def is_allowed(self, url: str, user_agent: str = "*") -> bool:
        if self.disallow_all:
            return False
        if self.allow_all:
            return True
        parts = urlsplit(url)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        if path == "/robots.txt":
            return True
        group = self._group(user_agent)
        if not group:
            return True
        verdict: Tuple[int, bool] = (-1, True)
        for allow, pattern, regex in group["rules"]:
            if regex.match(path):
                length = len(pattern)
                if length > verdict[0] or (length == verdict[0] and allow):
                    verdict = (length, allow)
        return verdict[1]

    def crawl_delay(self, user_agent: str = "*") -> Optional[float]:
        group = self._group(user_agent)
        return None if not group else group["delay"]

    def listed_paths(self, user_agent: str = "*") -> List[str]:
        """Literal (wildcard-free) paths this group explicitly Allows."""
        group = self._group(user_agent)
        if not group:
            return []
        return [p for allow, p, _ in group["rules"]
                if allow and "*" not in p and "$" not in p and p.startswith("/")]


def origin_of(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}"


class RobotsCache:
    """Per-origin robots.txt cache. ``fetch`` is an async callable
    ``(url) -> (status_code | None, text)`` supplied by the crawler, so the
    robots request goes through the same scope check, rate limit and client."""

    def __init__(self, ttl: float = CACHE_TTL):
        self.ttl = ttl
        self._cache: Dict[str, Tuple[float, RobotsRules]] = {}

    def cached(self, origin: str) -> Optional[RobotsRules]:
        hit = self._cache.get(origin)
        if hit and time.monotonic() - hit[0] < self.ttl:
            return hit[1]
        return None

    def put(self, origin: str, rules: RobotsRules) -> None:
        self._cache[origin] = (time.monotonic(), rules)

    def clear(self) -> None:
        self._cache.clear()

    async def get(self, url: str, fetch) -> RobotsRules:
        origin = origin_of(url)
        rules = self.cached(origin)
        if rules is not None:
            return rules
        status, text = await fetch(origin + "/robots.txt")
        if status is None or status >= 500:
            rules = RobotsRules(disallow_all=True)       # unreachable: be conservative
        elif status >= 400:
            rules = RobotsRules(allow_all=True)          # no robots.txt
        elif 200 <= status < 300:
            rules = RobotsRules(text[:MAX_ROBOTS_BYTES])
        else:
            rules = RobotsRules(allow_all=True)
        self.put(origin, rules)
        return rules


# Process-wide cache shared by every crawl job.
CACHE = RobotsCache()


def is_allowed(url: str, user_agent: str = "*") -> bool:
    """Check a URL against the cached rules for its origin.

    Returns True when no rules are cached yet; the crawler always loads the
    rules (``CACHE.get``) before it asks."""
    rules = CACHE.cached(origin_of(url))
    return True if rules is None else rules.is_allowed(url, user_agent)


def crawl_delay(user_agent: str = "*", url: Optional[str] = None) -> Optional[float]:
    """Crawl-delay for ``user_agent``. With ``url`` the answer is for that
    origin; without it, the largest delay any cached origin asks for."""
    if url is not None:
        rules = CACHE.cached(origin_of(url))
        return None if rules is None else rules.crawl_delay(user_agent)
    delays = [r.crawl_delay(user_agent) for _, r in CACHE._cache.values()]
    delays = [d for d in delays if d is not None]
    return max(delays) if delays else None
