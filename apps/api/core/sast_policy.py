"""Explain only bounded, source-free severity signals from existing SAST results."""

import math
import re

from scanners.adapters.semgrep.parser import POLICY_SHA256, RULE_RATINGS

VERSION = "code-security-v1"
SCANNERS = ("semgrep", "codeql")
QUALITY_TAGS = frozenset(
    {
        "quality",
        "maintainability",
        "reliability",
        "correctness",
        "readability",
        "performance",
        "efficiency",
        "accuracy",
    }
)
# An unrated security observation requires review even if another run reported only quality.
RANK = {"info": 0, "unknown": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


def limited_semgrep(profile):
    return "semgrep_rules" in profile or bool(profile.get("excluded_paths"))


def card_severity(previous, observed):
    """Keep rated risk on the card. Each gate uses its own observations."""
    return max((previous, observed), key=lambda value: RANK.get(value, 1))


def _allowed(value, levels):
    return value if value in levels else None


def _score(value):
    if type(value) not in (int, float, str):
        return None
    if isinstance(value, str) and not re.fullmatch(r"[0-9]{1,2}(?:\.[0-9]+)?", value):
        return None
    try:
        score = float(value)
    except (OverflowError, ValueError):
        return None
    return score if math.isfinite(score) and 0 <= score <= 10 else None


def codeql_rating(rule, result):
    """A diagnostic level is never a substitute for a security score."""
    properties = rule.get("properties", {})
    tags = properties.get("tags", [])
    if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
        raise ValueError("Invalid CodeQL tags")
    problem = _allowed(properties.get("problem.severity"), ("error", "warning", "recommendation"))
    level = _allowed(
        result.get("level", rule.get("defaultConfiguration", {}).get("level")),
        ("error", "warning", "note", "none"),
    )
    details = {"policy": VERSION, "problem_severity": problem, "result_level": level}
    if "security-severity" not in properties:
        if "security" not in tags and not QUALITY_TAGS.isdisjoint(tags):
            return "info", {**details, "source": "quality-tags"}
        return "unknown", {**details, "source": "missing-score"}
    score = _score(properties["security-severity"])
    if score is None:
        return "unknown", {**details, "source": "invalid-score"}
    severity = (
        "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
    )
    return severity, {**details, "source": "security-score", "security_score": score}


def semgrep_rating(rule_id, original, digest):
    """Only the pinned local ruleset can explain a normalized Semgrep rating."""
    details = {
        "policy": VERSION,
        "engine_level": _allowed(original, ("ERROR", "WARNING", "INFO")),
    }
    if digest != POLICY_SHA256 or rule_id not in RULE_RATINGS:
        return {**details, "source": "recorded"}
    level, explicit = RULE_RATINGS[rule_id]
    return {
        **details,
        "source": "rule-security" if explicit else "rule-level",
        "rule_level": level,
    }
