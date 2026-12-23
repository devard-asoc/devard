import pytest
from core.codeql_findings import recorded_rating, rows
from core.sast_policy import card_severity, codeql_rating, semgrep_rating

from scanners.adapters.semgrep.parser import POLICY_SHA256, RULE_RATINGS, RULES


@pytest.mark.parametrize(
    "score, expected",
    [
        (0, "low"),
        ("3.9", "low"),
        ("4", "medium"),
        (6.99, "medium"),
        ("7.0", "high"),
        (8.99, "high"),
        ("9", "critical"),
        (10, "critical"),
    ],
)
def test_security_score_is_independent_of_diagnostic_level(score, expected):
    rule = {"properties": {"security-severity": score, "problem.severity": "recommendation"}}
    severity, details = codeql_rating(rule, {"level": "note"})
    assert severity == expected
    assert details == {
        "policy": "code-security-v1",
        "source": "security-score",
        "security_score": float(score),
        "problem_severity": "recommendation",
        "result_level": "note",
    }


@pytest.mark.parametrize(
    "value", [True, False, None, -0.1, "10.1", "NaN", float("inf"), 10**350, [], {}, "", "8_0"]
)
def test_invalid_score_never_becomes_quality_or_a_valid_rating(value):
    severity, details = codeql_rating(
        {"properties": {"security-severity": value, "tags": ["quality"]}}, {}
    )
    assert severity == "unknown" and details["source"] == "invalid-score"
    assert "security_score" not in details


def test_quality_error_and_missing_security_score_are_different():
    props = {"tags": ["correctness"], "problem.severity": "error"}
    rule = {"properties": props, "defaultConfiguration": {"level": "warning"}}
    severity, details = codeql_rating(rule, {})
    assert (severity, details["source"], details["result_level"]) == (
        "info",
        "quality-tags",
        "warning",
    )
    props["tags"].append("security")
    severity, details = codeql_rating(rule, {"level": "note"})
    assert (severity, details["source"], details["result_level"]) == (
        "unknown",
        "missing-score",
        "note",
    )


def test_only_allowlisted_diagnostics_are_stored_and_lookups_are_scoped_to_sarif_run():
    def run(props, level):
        rule = {"id": "test/rule", "properties": props}
        return {
            "tool": {"driver": {}, "extensions": [{"rules": [rule]}]},
            "results": [{"ruleId": "test/rule", "level": level}],
        }

    report = {
        "runs": [
            run({"security-severity": 7.6, "problem.severity": "warning"}, "error"),
            run({"tags": ["quality"], "problem.severity": "private"}, ["private"]),
        ]
    }
    first, second = rows(report, [])
    assert first["original_severity"] == "warning"
    assert second["original_severity"] == "unknown"
    assert second["severity"] == "info" and "private" not in str(second["metadata"])
    assert recorded_rating(report, 1, "test/rule") == second["metadata"]["sast"]
    assert recorded_rating(report, 1, "other") is None
    assert recorded_rating(report, 2, "test/rule") is None
    assert recorded_rating(report, -1, "test/rule") is None


def test_semgrep_catalog_is_pinned_and_never_promotes_engine_error_over_explicit_info():
    rule = next(
        key
        for key, (_, severity, _) in RULES.items()
        if severity == "info" and RULE_RATINGS[key] == ("ERROR", True)
    )
    details = semgrep_rating(rule, "ERROR", POLICY_SHA256)
    assert details["source"] == "rule-security" and details["rule_level"] == "ERROR"
    assert semgrep_rating(rule, "ERROR", "old")["source"] == "recorded"
    assert semgrep_rating(rule, "private", "old")["engine_level"] is None
    assert semgrep_rating("appsec.python.eval", "INFO", POLICY_SHA256)["source"] == "rule-level"


def test_card_keeps_rated_risk_and_review_takes_precedence_over_quality():
    assert card_severity("info", "unknown") == "unknown"
    assert card_severity("unknown", "medium") == "medium"
    assert card_severity("info", "high") == "high"
    assert card_severity("critical", "unknown") == "critical"
