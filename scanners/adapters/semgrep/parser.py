"""Semgrep JSON to bounded observations; source context always comes from snapshot."""

import hashlib
import json
from pathlib import Path

import yaml

from .languages import supported

MAX_REPORT = 20 * 1024 * 1024
PARSER_VERSION = "semgrep-json-v2"
_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
_POLICY_BYTES = Path(__file__).with_name("rules.yaml").read_bytes()
POLICY_SHA256 = hashlib.sha256(_POLICY_BYTES).hexdigest()
_POLICY = yaml.safe_load(_POLICY_BYTES)
RULE_LANGUAGES = {row["id"]: frozenset(row["languages"]) for row in _POLICY["rules"]}
RULE_RATINGS = {
    row["id"]: (row["severity"], "security-severity" in row["metadata"])
    for row in _POLICY["rules"]
}
RULES = {
    row["id"]: (
        row["message"][:200],
        row["metadata"].get("security-severity", _SEVERITY[row["severity"]]).lower(),
        row["metadata"]["cwe"],
    )
    for row in _POLICY["rules"]
}
# A display hint only. Never attribute a newer policy to a historical result.
RULE_MATCH_KINDS = {
    row["id"]: (
        "flow" if row.get("mode") == "taint"
        else "alternatives" if "pattern-either" in row
        else "combined" if "patterns" in row
        else "pattern"
    )
    for row in _POLICY["rules"]
}
RULE_CONDITIONS = {
    row["id"]: {
        key: value for key, value in row.items()
        if key.startswith("pattern") or key in {"mode", "options", "languages"}
    }
    for row in _POLICY["rules"]
}
del _POLICY, _POLICY_BYTES


class ParseError(ValueError):
    pass


def _parse_error(error):
    kind = error.get("type") if isinstance(error, dict) else None
    # PartialParsing carries private locations in the second array element.
    if isinstance(kind, list):
        kind = kind[0] if kind else None
    return kind in ("Syntax error", "PartialParsing", "ParseError", "LexicalError")


def parse(report, sources, scanner_version):
    rows, coverage, _ = parse_with_coverage(report, sources, scanner_version)
    return rows, coverage


def parse_with_coverage(report, sources, scanner_version):
    """Return source-free counters from the same validated paths used for coverage."""
    if len(report) > MAX_REPORT:
        raise ParseError("report_size")
    try:
        data = json.loads(report)
        if not isinstance(data, dict) or data.get("version") != scanner_version:
            raise ParseError("report_version")
        if data.get("engine_requested") != "OSS":
            raise ParseError("unsupported_engine")
        results, errors = data["results"], data["errors"]
        if not isinstance(results, list) or not isinstance(errors, list) or len(results) > 100000:
            raise ParseError("report_shape")
        scanned = data["paths"]["scanned"]
        if not isinstance(scanned, list) or not all(isinstance(p, str) for p in scanned):
            raise ParseError("coverage_shape")

        def relative(path):
            if path.startswith("/input/"):
                path = path[len("/input/") :]
            if path.startswith("./"):
                path = path[2:]
            if path not in sources:
                raise ParseError("path_outside_snapshot")
            return path

        scanned = {relative(path) for path in scanned}
        expected = {path for path in sources if supported(path)}
        counters = {
            "expected_files": len(expected),
            "scanned_files": len(expected & scanned),
            "error_count": len(errors),
            "parse_error_count": sum(_parse_error(error) for error in errors),
        }
        coverage = "partial" if errors or not expected <= scanned else "complete"
        if not expected:
            return [], "unsupported", counters
        parsed = []
        for index, item in enumerate(results):
            if item["extra"].get("engine_kind") != "OSS":
                raise ParseError("unsupported_engine")
            rule = item["check_id"]
            # Semgrep prefixes config-relative rule IDs; accept only exact known suffix.
            if not isinstance(rule, str) or len(rule) > 500:
                raise ParseError("unknown_rule")
            while rule not in RULES:
                _, separator, rule = rule.partition(".")
                if not separator:
                    raise ParseError("unknown_rule")
            path = relative(item["path"])
            start, end = item["start"]["line"], item["end"]["line"]
            lines = sources[path].decode("utf-8").replace("\r\n", "\n").split("\n")
            if (
                type(start) is not int
                or type(end) is not int
                or not 1 <= start <= end <= len(lines)
            ):
                raise ParseError("coordinates")
            original = item["extra"]["severity"]
            if original not in ("ERROR", "WARNING", "INFO"):
                raise ParseError("severity")
            snippet = "\n".join(lines[start - 1 : end])
            context = "\n".join(line.rstrip() for line in lines[start - 1 : end])
            title, severity, cwe = RULES[rule]
            parsed.append(
                {
                    "result_index": index,
                    "rule_id": rule,
                    "path": path,
                    "start_line": start,
                    "end_line": end,
                    "snippet": snippet[:16000],
                    "context_sha256": hashlib.sha256(context.encode()).hexdigest(),
                    "title": title,
                    "severity": severity,
                    "original_severity": original,
                    "cwe": cwe,
                }
            )
        return parsed, coverage, counters
    except (KeyError, TypeError, UnicodeError, ValueError, AttributeError) as exc:
        if isinstance(exc, ParseError):
            raise
        raise ParseError("malformed_report") from exc
