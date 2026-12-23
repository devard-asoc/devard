"""Frozen report diagnostics for migration 0059. Never store exception text."""

from .scan_log_codes_v2 import DIAGNOSTICS as V2_DIAGNOSTICS

RUNNER_REPORT_DETAILS = frozenset(
    {
        "report_rejected_400",
        "report_rejected_413",
        "report_rejected_422",
        "report_collection_failed",
        "report_format_invalid",
        "report_redaction_failed",
        "report_packaging_failed",
        "report_incomplete",
        "report_unknown_file",
        "report_too_large",
    }
)

# Only the API can attest that it read a stored report and validated its digest.
INTAKE_REPORT_DETAILS = frozenset(
    {
        "report_missing",
        "report_exit_unexpected",
        "report_hash_mismatch",
        "report_read_failed",
        "report_exit_mismatch",
    }
)

DIAGNOSTICS = V2_DIAGNOSTICS | RUNNER_REPORT_DETAILS | INTAKE_REPORT_DETAILS
