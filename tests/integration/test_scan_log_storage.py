"""Exercise the database observers with synthetic rows, no workers or external services."""

import uuid

import pytest
from core.models import (
    DastRun,
    DastTarget,
    JobAttempt,
    Organization,
    PersonalCodeQLJob,
    Project,
    RegistryImport,
    RepositoryConnection,
    ScanLogEvent,
    ScannerJob,
    ScanRun,
    SonarSubmission,
    SourceImport,
    SourceSnapshot,
)
from core.scan_log_models import safe_coverage, safe_diagnostic, safe_status
from django.contrib.auth import get_user_model
from django.db import IntegrityError, connection, transaction
from django.utils import timezone

pytestmark = pytest.mark.django_db


@pytest.fixture
def run():
    user = get_user_model().objects.create_user(username="journal")
    org = Organization.objects.create(name="Test")
    project = Project.objects.create(organization=org, name="Test")
    snapshot = SourceSnapshot.objects.create(project=project, uploaded_by=user, manifest={})
    return ScanRun.objects.create(
        project=project, created_by=user, snapshot=snapshot, profile={"private": "PRIVATE"}
    )


def events(obj, stream="run"):
    return ScanLogEvent.objects.filter(stream=stream, stream_id=obj.pk).order_by("id")


def test_lifecycle_captures_bulk_writes_coverage_and_retries_but_not_heartbeats(run):
    job = ScannerJob(run=run, status="blocked", max_attempts=2)
    ScannerJob.objects.bulk_create([job])
    run.jobs.update(status="queued")
    run.jobs.update(status="queued", coverage="unknown")
    run.jobs.update(status="running")
    attempt = JobAttempt.objects.create(
        job=job,
        fencing_token=1,
        runner_id="PRIVATE",
        lease_expires_at=timezone.now(),
        hard_deadline=timezone.now(),
    )
    attempt.status = "running"
    attempt.save()
    attempt.lease_expires_at = timezone.now()
    attempt.save()
    job.attempts.update(status="timed_out", diagnostic_code="lease_expired")
    run.jobs.update(status="queued")
    run.jobs.update(status="running")
    run.jobs.update(coverage="partial")

    rows = list(events(run))
    assert [(r.kind, r.subject_id, r.status, r.initial) for r in rows] == [
        ("run", run.id, "pending", True),
        ("job", job.id, "blocked", True),
        ("job", job.id, "queued", False),
        ("job", job.id, "running", False),
        ("attempt", attempt.id, "leased", True),
        ("attempt", attempt.id, "running", False),
        ("attempt", attempt.id, "timed_out", False),
        ("job", job.id, "queued", False),
        ("job", job.id, "running", False),
        ("job", job.id, "running", False),
    ]
    assert rows[6].diagnostic_code == "lease_expired"
    assert rows[-1].coverage == "partial"
    assert all(timezone.is_aware(row.at) for row in rows)
    assert rows[-1].at > rows[0].at
    assert "PRIVATE" not in str(list(events(run).values()))


def test_events_share_the_source_transaction_and_cannot_be_overwritten(run):
    with transaction.atomic():
        with connection.cursor() as cursor:
            cursor.execute("UPDATE core_scanrun SET status = 'cancelled' WHERE id = %s", [run.pk])
        assert events(run).last().status == "cancelled"
        transaction.set_rollback(True)
    run.refresh_from_db()
    assert events(run).get().status == run.status == "pending"
    with pytest.raises(IntegrityError, match="append-only"), transaction.atomic():
        events(run).update(status="failed")
    with pytest.raises(IntegrityError, match="append-only"), transaction.atomic():
        events(run).delete()
    assert events(run).get().status == "pending"


def test_log_only_retains_safe_codes_and_signed_exit_code(run):
    job = ScannerJob.objects.create(
        run=run, status="PRIVATE", coverage="PRIVATE", diagnostic_code="private_unknown_code"
    )
    event = events(run).last()
    assert event.status == safe_status(job.status) == "unknown"
    assert event.coverage == safe_coverage(job.coverage) == ""
    assert event.diagnostic_code == safe_diagnostic(job.diagnostic_code) == ""
    attempt = JobAttempt.objects.create(
        job=job,
        fencing_token=1,
        lease_expires_at=timezone.now(),
        hard_deadline=timezone.now(),
    )
    code = "codeql_uncovered:private_language"
    job.attempts.update(status="succeeded", exit_code=0, diagnostic_code=code)
    assert events(run).last().diagnostic_code == safe_diagnostic(code) == "codeql_uncovered"
    assert events(run).last().exit_code == 0
    job.attempts.update(status="failed", exit_code=-9, diagnostic_code="runner_error")
    last = events(run).last()
    assert (last.subject_id, last.exit_code, last.diagnostic_code) == (
        attempt.pk,
        -9,
        "runner_error",
    )
    assert all(fn([]) in {"", "unknown"} for fn in (safe_status, safe_coverage, safe_diagnostic))


def test_auxiliary_streams_are_isolated_and_omit_free_text(run):
    user, project = run.created_by, run.project
    target = DastTarget.objects.create(project=project, created_by=user)
    dast = DastRun.objects.create(target=target, created_by=user, target_revision=1, profile={})
    repo = RepositoryConnection.objects.create(
        project=project, remote_project_id=1, allowed_refs=[], verified_at=timezone.now()
    )
    source = SourceImport.objects.create(
        connection=repo, project=project, connection_revision=1, created_by=user, ref="PRIVATE"
    )
    registry = RegistryImport.objects.create(project=project, created_by=user, reference="PRIVATE")
    sonar = SonarSubmission.objects.create(
        run=run, requested_by=user, request_key=uuid.uuid4(), ci_evidence={"value": "PRIVATE"}
    )
    personal = PersonalCodeQLJob.objects.create(owner=user, snapshot=run.snapshot)

    DastRun.objects.update(
        status="cancelled",
        cancelled_at=timezone.now(),
        coverage="partial",
        diagnostic_code="restore_activation_quarantine",
    )
    SourceImport.objects.update(status="failed", diagnostic_code="ref_moved")
    RegistryImport.objects.update(status="failed", diagnostic_code="worker_deadline")
    SonarSubmission.objects.update(status="interrupted")
    PersonalCodeQLJob.objects.update(status="failed", diagnostic="PRIVATE")
    for item, kind, status, diagnostic in [
        (dast, "dast", "cancelled", "restore_activation_quarantine"),
        (source, "import", "failed", "ref_moved"),
        (registry, "registry", "failed", "worker_deadline"),
        (sonar, "sonar", "interrupted", ""),
        (personal, "personal", "failed", ""),
    ]:
        first, last = events(item, kind)
        assert first.initial and first.status == "queued"
        assert not last.initial and last.kind == kind and last.subject_id == item.id
        assert (last.status, last.diagnostic_code) == (status, diagnostic)
    assert events(dast, "dast").last().coverage == "partial"
    assert events(run).count() == 1
    assert "PRIVATE" not in str(list(ScanLogEvent.objects.values()))
