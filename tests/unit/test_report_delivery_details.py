"""Report transport classification uses only fixed codes and negotiated capabilities."""

import json
from pathlib import Path
from urllib.error import HTTPError

import pytest
from core.execution import REPORT_ISSUES
from core.scan_log_codes_v3 import INTAKE_REPORT_DETAILS, RUNNER_REPORT_DETAILS
from jsonschema import Draft202012Validator

from services.runner.runtime import ReportDelivery

SCHEMA = json.loads(Path("packages/contracts/finalize.schema.json").read_bytes())
DETAILS = {"report_diagnostics": True, "report_diagnostics_v2": True}


@pytest.mark.parametrize(
    "stage,error,expected",
    [
        ("collect", OSError("PRIVATE"), "report_collection_failed"),
        ("format", ValueError("checkov_scan_incomplete"), "report_incomplete"),
        ("format", ValueError("incomplete_check_list"), "report_incomplete"),
        ("format", ValueError("unknown_check_file"), "report_unknown_file"),
        ("format", ValueError("report_too_large"), "report_too_large"),
        ("format", ValueError("PRIVATE"), "report_format_invalid"),
        ("format", ValueError(["PRIVATE"]), "report_format_invalid"),
        ("format", json.JSONDecodeError("PRIVATE", "PRIVATE", 0), "report_invalid_json"),
        ("format", ValueError("report_missing"), "report_format_invalid"),
        ("redact", ValueError("PRIVATE"), "report_redaction_failed"),
        ("package", KeyError("PRIVATE"), "report_packaging_failed"),
        ("prepare", RuntimeError("PRIVATE"), "report_preparation_failed"),
    ],
)
def test_report_stage_is_sanitized(stage, error, expected):
    delivery = ReportDelivery(DETAILS, None)
    delivery.exited(0)
    delivery.stage = stage
    failure = delivery.failure(error)
    assert failure == {"outcome": "failed", "exit_code": 0, "report_issue": expected}
    Draft202012Validator(SCHEMA).validate(failure)


@pytest.mark.parametrize("code", [400, 413, 422, 429, 500, 503])
@pytest.mark.parametrize(
    "flags", [{}, {"report_diagnostics_v2": True}, {"report_diagnostics": True}, DETAILS]
)
def test_report_upload_rejection_is_versioned(code, flags):
    class Api:
        def report(self, data):
            raise HTTPError("PRIVATE", code, "PRIVATE", {}, None)

    delivery = ReportDelivery(flags, Api())
    delivery.exited(1)
    with pytest.raises(HTTPError) as exc:
        delivery.upload(b"PRIVATE")
    result = delivery.failure(exc.value)
    expected = {"outcome": "failed", "exit_code": 1}
    if flags.get("report_diagnostics"):
        expected["report_issue"] = "report_upload_failed"
        if code in (400, 413, 422):
            expected["report_issue"] = (
                f"report_rejected_{code}" if flags == DETAILS else "report_rejected"
            )
    assert result == expected
    Draft202012Validator(SCHEMA).validate(result)


def test_only_runner_side_codes_can_be_submitted():
    assert set(SCHEMA["properties"]["report_issue"]["enum"]) == REPORT_ISSUES
    assert RUNNER_REPORT_DETAILS <= REPORT_ISSUES
    assert not INTAKE_REPORT_DETAILS.intersection(REPORT_ISSUES)
