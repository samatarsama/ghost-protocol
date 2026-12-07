"""CVSS v3 severity bucketing and letter grading.

Severity buckets follow the CVSS v3.x qualitative rating scale. The letter
grade is this suite's own summary scale (A best, F worst), finer than the
severity buckets so a 4.3 and a 6.8 do not look the same:

    A  0.0 - 3.9   none / low
    B  4.0 - 4.9   medium, lower half
    C  5.0 - 6.9   medium
    D  7.0 - 7.9   high, lower half
    E  8.0 - 8.9   high
    F  9.0 - 10.0  critical

A target's overall grade is the grade of its worst score: one critical CVE
is not averaged away by ten low ones.
"""
from typing import Iterable, Optional

SEVERITIES = ("none", "low", "medium", "high", "critical")
GRADES = ("A", "B", "C", "D", "E", "F")

# CVSS severity -> the reports module's Severity literal.
REPORT_SEVERITY = {"none": "info", "low": "low", "medium": "medium",
                   "high": "high", "critical": "critical"}


def _coerce(score) -> Optional[float]:
    """A float clamped to 0.0-10.0, or None for missing / unparseable scores."""
    if score is None or isinstance(score, bool):
        return None
    try:
        value = float(score)
    except (TypeError, ValueError):
        return None
    if value != value:  # NaN
        return None
    return max(0.0, min(10.0, value))


def severity_from_score(score) -> str:
    value = _coerce(score)
    if value is None or value == 0.0:
        return "none"
    if value < 4.0:
        return "low"
    if value < 7.0:
        return "medium"
    if value < 9.0:
        return "high"
    return "critical"


def grade_letter(score) -> str:
    value = _coerce(score)
    if value is None or value < 4.0:
        return "A"
    if value < 5.0:
        return "B"
    if value < 7.0:
        return "C"
    if value < 8.0:
        return "D"
    if value < 9.0:
        return "E"
    return "F"


def report_severity(score) -> str:
    """Severity string accepted by the reports API (none -> info)."""
    return REPORT_SEVERITY[severity_from_score(score)]


def aggregate_grade(scores: Iterable) -> dict:
    """Grade a whole target from the CVSS scores of everything found on it.

    Unscored entries (None) are counted under ``unscored`` and otherwise
    ignored. With no scores at all the grade is A and ``count`` is 0, which
    means "nothing known was matched", not "verified clean".
    """
    raw = list(scores or [])
    valid = [v for v in (_coerce(s) for s in raw) if v is not None]
    by_severity = {name: 0 for name in SEVERITIES}
    for value in valid:
        by_severity[severity_from_score(value)] += 1
    worst = max(valid) if valid else None
    return {
        "grade": grade_letter(worst),
        "worst": worst,
        "worst_severity": severity_from_score(worst),
        "average": round(sum(valid) / len(valid), 2) if valid else None,
        "count": len(valid),
        "unscored": len(raw) - len(valid),
        "by_severity": by_severity,
    }


# ---------------------------------------------------------------------------
# CVSS v3.x base score from a vector string (used to sanity-check stored data)
# ---------------------------------------------------------------------------
_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR = {False: {"N": 0.85, "L": 0.62, "H": 0.27}, True: {"N": 0.85, "L": 0.68, "H": 0.5}}


def _roundup(value: float) -> float:
    """CVSS v3.1 Roundup: smallest one-decimal number >= value, float-safe."""
    scaled = int(round(value * 100000))
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (scaled // 10000 + 1) / 10.0


def base_score_from_vector(vector: str) -> Optional[float]:
    """Base score of a ``CVSS:3.x/AV:.../A:...`` vector, or None if it is not one."""
    parts = str(vector or "").split("/")
    if not parts or not parts[0].startswith("CVSS:3"):
        return None
    metrics = dict(p.split(":", 1) for p in parts[1:] if ":" in p)
    try:
        changed = {"U": False, "C": True}[metrics["S"]]
        exploitability = (8.22 * _W["AV"][metrics["AV"]] * _W["AC"][metrics["AC"]]
                          * _PR[changed][metrics["PR"]] * _W["UI"][metrics["UI"]])
        iss = 1 - (1 - _W["C"][metrics["C"]]) * (1 - _W["I"][metrics["I"]]) * (1 - _W["A"][metrics["A"]])
    except KeyError:
        return None
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    if impact <= 0:
        return 0.0
    total = 1.08 * (impact + exploitability) if changed else impact + exploitability
    return _roundup(min(total, 10.0))
