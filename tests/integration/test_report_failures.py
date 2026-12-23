"""Server-side report diagnostics using only synthetic reports and local storage."""

import pytest
from core import execution
from core.models import JobAttempt, Observation, ScanLogEvent
from rest_framework.exceptions import ValidationError

from scanners.adapters.source_full import PROFILE_IDS
from tests.integration.test_execution import job as job
from tests.integration.test_gitleaks import gitleaks_job as gitleaks_job
from tests.integration.test_gitleaks import safe_report
from tests.unit.test_semgrep import report, result

pytestmark = pytest.mark.django_db


def assert_rejected(lease, exit_code, diagnostic, run_status="failed"):
    attempt_id = lease["attempt_id"]
    payload = {"outcome": "completed", "exit_code": exit_code}
    for _ in range(2):
        assert execution.finalize(attempt_id, payload) == {
            "run_id": lease["run_id"],
            "status": run_status,
        }
    attempt = JobAttempt.objects.get(pk=attempt_id)
    assert attempt.status == attempt.job.status == "failed"
    assert attempt.job.coverage == "error"
    assert attempt.exit_code == exit_code
    assert attempt.diagnostic_code == diagnostic
    event = ScanLogEvent.objects.get(
        stream="run",
        stream_id=lease["run_id"],
        kind="attempt",
        subject_id=attempt_id,
        status="failed",
    )
    assert event.diagnostic_code == diagnostic
    assert event.exit_code == exit_code
    assert not Observation.objects.filter(attempt=attempt).exists()


@pytest.mark.parametrize(
    "content,exit_code,diagnostic",
    [
        (None, 0, "report_missing"),
        (None, 2, "report_missing"),
        (report(), None, "report_exit_unexpected"),
        (report(), 2, "report_exit_unexpected"),
        (report(scanned=["PRIVATE.py"]), 0, "report_validation_failed"),
    ],
)
def test_completed_attempt_requires_report_and_allowed_exit(job, content, exit_code, diagnostic):
    _, lease, *_ = job
    if content is not None:
        execution.store_report(lease["attempt_id"], content)
    assert_rejected(lease, exit_code, diagnostic)


def test_report_hash_checked_before_parsing(job, settings):
    _, lease, *_ = job
    artifact = execution.store_report(lease["attempt_id"], report())
    (settings.ARTIFACT_ROOT / artifact.object_key).write_bytes(report([result()]))
    assert_rejected(lease, 0, "report_hash_mismatch")


@pytest.mark.parametrize("scanner", ["trivy", "grype"])
def test_stored_report_without_inventory_has_dependency_diagnostic(job, scanner):
    run, lease, *_ = job
    run.jobs.update(scanner=scanner)
    execution.store_report(lease["attempt_id"], b"{}")
    assert_rejected(lease, 0, "dependency_artifact_missing")


@pytest.mark.parametrize(
    "missing,diagnostic",
    [("report", "report_read_failed"), ("snapshot", "report_validation_failed")],
)
def test_only_failed_report_reads_get_read_diagnostic(job, settings, missing, diagnostic):
    run, lease, *_ = job
    artifact = execution.store_report(lease["attempt_id"], report())
    key = artifact.object_key if missing == "report" else run.snapshot.object_key
    (settings.ARTIFACT_ROOT / key).unlink()
    assert_rejected(lease, 0, diagnostic)


@pytest.mark.parametrize("message", ["report_hash", "report_missing", "PRIVATE"])
def test_parser_exception_text_never_selects_diagnostic(job, monkeypatch, message):
    _, lease, *_ = job
    execution.store_report(lease["attempt_id"], report())

    def reject(*args):
        raise execution.ParseError(message)

    monkeypatch.setattr(execution, "parse_with_coverage", reject)
    assert_rejected(lease, 0, "report_validation_failed")


def test_gitleaks_findings_with_clean_exit_are_rejected(gitleaks_job):
    run, lease, *_ = gitleaks_job
    execution.store_report(lease["attempt_id"], safe_report(run))
    # The required Semgrep job is still queued.
    assert_rejected(lease, 0, "report_exit_mismatch", run_status="running")


@pytest.mark.parametrize(
    "scanner,exit_code,rows,coverage,diagnostic",
    [
        ("checkov", 1, [], "complete", "report_exit_mismatch"),
        ("osv", 0, [{}], "complete", "report_exit_mismatch"),
        ("osv", 128, [{}], "complete", "report_exit_mismatch"),
        ("osv", 128, [], "partial", "report_validation_failed"),
    ],
)
def test_source_check_exit_consistency(
    job, monkeypatch, scanner, exit_code, rows, coverage, diagnostic
):
    run, lease, *_ = job
    run.jobs.update(scanner=scanner, profile={"id": PROFILE_IDS[scanner]})
    monkeypatch.setattr(execution, "source_check_report", lambda *args: (rows, coverage))
    execution.store_report(lease["attempt_id"], b"{}")
    assert_rejected(lease, exit_code, diagnostic)


def test_runner_cannot_claim_server_validation_result(job):
    _, lease, *_ = job
    with pytest.raises(ValidationError):
        execution.finalize(
            lease["attempt_id"],
            {"outcome": "failed", "exit_code": 0, "report_issue": "report_hash_mismatch"},
        )
    assert JobAttempt.objects.get(pk=lease["attempt_id"]).status == "leased"
