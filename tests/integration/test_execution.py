import hashlib
import io
import json
import zipfile
from datetime import timedelta

import pytest
from core import execution
from core.models import (
    Evidence,
    Finding,
    JobAttempt,
    Membership,
    Observation,
    Organization,
    Project,
)
from core.services import Conflict, create_run, upload_snapshot
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from tests.unit.test_semgrep import report, result

pytestmark = pytest.mark.django_db


def fixture_project(settings, tmp_path, scanner_version="1.99.0"):
    settings.ORCHESTRATION = "legacy"
    settings.STORAGE_BACKEND = "local"
    settings.ARTIFACT_ROOT = tmp_path / "artifacts"
    settings.RUNNER_TOKEN = "test-runner-token"
    settings.RUNNER_ALLOW_LEGACY_BOOTSTRAP = True
    rules = __import__("pathlib").Path("scanners/adapters/semgrep/rules.yaml").read_bytes()
    profile = {
        "image": "test/semgrep@sha256:" + "a" * 64,
        "scanner_version": scanner_version,
        "platform": "linux/arm64",
        "rules_sha256": hashlib.sha256(rules).hexdigest(),
        "license_reviewed": True,
    }
    path = tmp_path / "profile.json"
    path.write_text(json.dumps(profile))
    settings.SCANNER_PROFILE = str(path)
    user = get_user_model().objects.create_user(username="developer")
    viewer = get_user_model().objects.create_user(username="viewer")
    org = Organization.objects.create(name="demo")
    project = Project.objects.create(organization=org, name="A")
    Membership.objects.create(user=user, project=project, role="developer")
    Membership.objects.create(user=viewer, project=project, role="viewer")
    return project, user, viewer


@pytest.fixture
def job(settings, tmp_path):
    project, user, viewer = fixture_project(settings, tmp_path)
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("demo.py", "eval(value)")
    from django.core.files.uploadedfile import SimpleUploadedFile

    snapshot = upload_snapshot(user, project.id, SimpleUploadedFile("source.zip", data.getvalue()))
    run, _ = create_run(user, project.id, snapshot.id, "test")
    # Legacy no-retry regressions explicitly exercise a budget of one.
    run.jobs.update(max_attempts=1)
    leased = execution.lease("runner-a")
    assert leased["run_id"] == str(run.id)
    return run, leased, user, viewer


def test_finalize_idempotent_and_viewer_cannot_read_code(job):
    run, leased, user, viewer = job
    attempt_id = leased["attempt_id"]
    artifact = execution.store_report(attempt_id, report([result()]))
    payload = {"exit_code": 0, "outcome": "completed"}
    assert execution.finalize(attempt_id, payload)["status"] == "completed"
    assert execution.finalize(attempt_id, payload)["status"] == "completed"
    assert Finding.objects.count() == Observation.objects.count() == Evidence.objects.count() == 1
    finding = Finding.objects.get()
    client = APIClient()
    client.force_authenticate(viewer)
    response = client.get(f"/api/v1/findings/{finding.id}")
    assert response.status_code == 200
    assert b"eval(value)" not in response.content
    assert "snippet" not in response.data["occurrences"][0]
    assert "source_context" not in response.data["occurrences"][0]
    assert client.get(f"/api/v1/artifacts/{artifact.id}/download").status_code == 403
    assert client.get(f"/api/v1/artifacts/{run.snapshot_id}/download").status_code == 403
    client.force_authenticate(user)
    assert (
        client.get(f"/api/v1/findings/{finding.id}").data["occurrences"][0]["snippet"]
        == "eval(value)"
    )
    source = client.get(f"/api/v1/findings/{finding.id}").data["occurrences"][0]["source_context"]
    assert source == {"start_line": 1, "lines": ["eval(value)"], "total_lines": 1}
    with pytest.raises(Conflict):
        execution.finalize(attempt_id, {"exit_code": 2, "outcome": "failed"})


def test_lease_expiry_late_finalize_and_no_retry(job):
    run, leased, *_ = job
    attempt_id = leased["attempt_id"]
    JobAttempt.objects.filter(id=attempt_id).update(
        lease_expires_at=timezone.now() - timedelta(seconds=1)
    )
    with pytest.raises(Conflict):
        execution.finalize(attempt_id, {"exit_code": 0, "outcome": "completed"})
    execution.reap_expired()
    run.refresh_from_db()
    assert run.status == "timed_out"
    assert execution.lease("another") is None
    assert Finding.objects.count() == 0


def test_cancel_revokes_callbacks(job):
    run, leased, user, _ = job
    execution.cancel(user, run.id)
    with pytest.raises(Conflict):
        execution.heartbeat(leased["attempt_id"])
    with pytest.raises(Conflict):
        execution.store_report(leased["attempt_id"], report())


def test_parser_failure_does_not_become_clean(job):
    run, leased, *_ = job
    run.jobs.update(max_attempts=2)
    execution.store_report(leased["attempt_id"], b"{}")
    assert (
        execution.finalize(leased["attempt_id"], {"exit_code": 0, "outcome": "completed"})["status"]
        == "failed"
    )
    run.refresh_from_db()
    assert run.coverage == "error"
    assert Finding.objects.count() == 0
    assert execution.lease("retry-runner") is None


def test_wrong_capability_and_runner_token(job):
    _, leased, *_ = job
    client = APIClient()
    assert client.post("/api/v1/internal/runner/lease", {"runner_id": "x"}).status_code in (
        401,
        403,
    )
    endpoint = f"/api/v1/internal/runner/attempts/{leased['attempt_id']}/heartbeat"
    assert client.post(endpoint, {}, HTTP_AUTHORIZATION="Bearer test-runner-token").status_code in (
        401,
        403,
    )
    assert (
        client.post(endpoint, {}, HTTP_AUTHORIZATION="Bearer " + leased["capability"]).status_code
        == 200
    )


def test_finding_identity_survives_line_shift(job):
    run, leased, user, _ = job
    execution.store_report(leased["attempt_id"], report([result()]))
    execution.finalize(leased["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    from django.core.files.uploadedfile import SimpleUploadedFile

    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("demo.py", "# new line\neval(value)")
    snapshot = upload_snapshot(user, run.project_id, SimpleUploadedFile("new.zip", data.getvalue()))
    next_run, _ = create_run(user, run.project_id, snapshot.id, "next-run")
    next_job = execution.lease("runner-a")
    item = result()
    item["start"]["line"] = item["end"]["line"] = 2
    execution.store_report(next_job["attempt_id"], report([item]))
    execution.finalize(next_job["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    assert Finding.objects.count() == 1
    assert Observation.objects.count() == 2
    client = APIClient()
    client.force_authenticate(user)
    response = client.get(f"/api/v1/projects/{run.project_id}/findings?run_id={next_run.id}")
    assert len(response.data["results"]) == 1


def test_idle_lease_is_explicit_no_content(job):
    client = APIClient()
    response = client.post(
        "/api/v1/internal/runner/lease",
        {"runner_id": "idle"},
        format="json",
        HTTP_AUTHORIZATION="Bearer test-runner-token",
    )
    assert response.status_code == 204
    assert response.content == b""


def test_jobs_response_matches_ui_contract_and_hides_capability(job):
    from pathlib import Path

    from jsonschema import Draft202012Validator, FormatChecker

    run, _, _, viewer = job
    client = APIClient()
    client.force_authenticate(viewer)
    response = client.get(f"/api/v1/scan-runs/{run.id}/jobs")
    assert response.status_code == 200
    contract = json.loads(Path("packages/contracts/openapi.json").read_text())
    schema = {"$ref": "#/components/schemas/JobList", "components": contract["components"]}
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(
        json.loads(response.content)
    )
    assert b"capability" not in response.content
    assert b"runner_id" not in response.content


def test_lost_lease_retries_once_and_revokes_old_callbacks(job):
    run, first, _, _ = job
    run.jobs.update(max_attempts=2)
    execution.store_report(first["attempt_id"], report([result()]))
    JobAttempt.objects.filter(id=first["attempt_id"]).update(
        lease_expires_at=timezone.now() - timedelta(seconds=1)
    )
    execution.reap_expired()
    execution.reap_expired()  # Old expired attempts must not requeue the new generation.
    run.refresh_from_db()
    assert run.status == "running"
    second = execution.lease("runner-b")
    assert second["attempt_number"] == 2
    assert second["fencing_token"] > first["fencing_token"]
    assert execution.lease("runner-c") is None
    for callback in (
        lambda: execution.heartbeat(first["attempt_id"]),
        lambda: execution.store_report(first["attempt_id"], report()),
        lambda: execution.finalize(first["attempt_id"], {"exit_code": 0, "outcome": "completed"}),
    ):
        with pytest.raises(Conflict):
            callback()
    execution.store_report(second["attempt_id"], report([result()]))
    execution.finalize(second["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    assert Observation.objects.count() == 1
    assert run.jobs.get().attempts.count() == 2
    assert JobAttempt.objects.get(id=first["attempt_id"]).diagnostic_code == "lease_expired"
    assert execution.lease("runner-c") is None


def test_retry_budget_exhaustion_and_hard_deadline(job):
    run, first, _, _ = job
    run.jobs.update(max_attempts=2)
    JobAttempt.objects.filter(id=first["attempt_id"]).update(
        lease_expires_at=timezone.now() - timedelta(seconds=1)
    )
    second = execution.lease("runner-b")
    JobAttempt.objects.filter(id=second["attempt_id"]).update(
        lease_expires_at=timezone.now() - timedelta(seconds=1)
    )
    execution.reap_expired()
    run.refresh_from_db()
    assert run.status == "timed_out"
    assert execution.lease("runner-c") is None
    assert run.jobs.get().attempts.count() == 2


def test_hard_deadline_is_not_retried(job):
    run, first, _, _ = job
    run.jobs.update(max_attempts=2)
    JobAttempt.objects.filter(id=first["attempt_id"]).update(
        hard_deadline=timezone.now() - timedelta(seconds=1)
    )
    execution.reap_expired()
    assert execution.lease("runner-b") is None
    assert run.jobs.get().attempts.count() == 1
    assert JobAttempt.objects.get(id=first["attempt_id"]).diagnostic_code == "hard_deadline"


@pytest.mark.parametrize(
    "other_status,coverage,required,expected",
    [
        ("succeeded", "complete", True, ("completed", "complete")),
        ("succeeded", "partial", True, ("partial", "partial")),
        ("failed", "error", True, ("failed", "error")),
        ("failed", "error", False, ("partial", "partial")),
        ("timed_out", "error", True, ("timed_out", "error")),
        ("succeeded", "unsupported", True, ("partial", "partial")),
    ],
)
def test_run_waits_for_all_jobs_and_aggregates_required_coverage(
    job, other_status, coverage, required, expected
):
    # Seeded secondary job tests aggregation only; this is not real Gitleaks evidence.
    from core.models import ScannerJob
    from django.db import transaction

    run, leased, user, _ = job
    other = ScannerJob.objects.create(
        run=run, scanner="gitleaks", required=required, status="queued"
    )
    execution.store_report(leased["attempt_id"], report([result()]))
    execution.finalize(leased["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    run.refresh_from_db()
    assert run.status == "running"
    assert run.finished_at is None
    assert execution.lease("semgrep-only") is None
    assert Observation.objects.count() == 1
    other.status, other.coverage = other_status, coverage
    other.save()
    with transaction.atomic():
        locked = type(run).objects.select_for_update().get(id=run.id)
        execution.aggregate_run(locked)
    run.refresh_from_db()
    assert (run.status, run.coverage) == expected
    assert run.finished_at is not None
    client = APIClient()
    client.force_authenticate(user)
    assert len(client.get(f"/api/v1/scan-runs/{run.id}/jobs").data["results"]) == 2


def test_cancel_preserves_terminal_attempt_history(job):
    from core.models import ScannerJob

    run, leased, user, _ = job
    ScannerJob.objects.create(run=run, scanner="gitleaks", status="queued")
    execution.store_report(leased["attempt_id"], report([result()]))
    execution.finalize(leased["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    execution.cancel(user, run.id)
    assert JobAttempt.objects.get(id=leased["attempt_id"]).status == "succeeded"
    assert run.jobs.get(scanner="semgrep").status == "succeeded"
    assert run.jobs.get(scanner="gitleaks").status == "cancelled"


@pytest.mark.django_db(transaction=True)
def test_concurrent_retry_leases_create_one_generation(job):
    from concurrent.futures import ThreadPoolExecutor

    from django.db import connections

    run, first, _, _ = job
    run.jobs.update(max_attempts=2)
    JobAttempt.objects.filter(id=first["attempt_id"]).update(
        lease_expires_at=timezone.now() - timedelta(seconds=1)
    )
    execution.reap_expired()

    def acquire(name):
        try:
            return execution.lease(name)
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(acquire, ["retry-a", "retry-b"]))
    assert sum(value is not None for value in results) == 1
    assert run.jobs.get().attempts.count() == 2
    assert run.jobs.get().attempts.filter(status="leased").count() == 1


def test_leased_job_matches_runner_contract(job):
    from pathlib import Path

    from jsonschema import Draft202012Validator, FormatChecker

    _, leased, _, _ = job
    schema = json.loads(Path("packages/contracts/job.schema.json").read_text())
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(leased)


def test_finding_context_includes_lines_before_and_after_multiline_range(job, monkeypatch):
    from core import finding_source

    run, *_ = job
    lines = [f"line {number}" for number in range(1, 41)]
    monkeypatch.setattr(
        finding_source, "sources_for", lambda *args: {"demo.py": "\n".join(lines).encode()}
    )
    source = finding_source.context(run.snapshot, "demo.py", 15, 18)
    assert source == {"start_line": 7, "lines": lines[6:26], "total_lines": 40}


def test_finding_context_without_line_shows_tracked_file(job, monkeypatch):
    from core import finding_source

    run, *_ = job
    monkeypatch.setattr(
        finding_source, "sources_for", lambda *args: {"demo.py": b"first\nsecond\nthird"}
    )
    assert finding_source.context(run.snapshot, "demo.py", None, None) == {
        "start_line": 1,
        "lines": ["first", "second", "third"],
        "total_lines": 3,
    }


@pytest.mark.parametrize(
    "rows,coverage,expected", [([], "complete", "completed"), ([], "partial", "failed"), ([{}], "complete", "failed")]
)
def test_osv_no_packages_exit_requires_complete_empty_evidence(job, monkeypatch, rows, coverage, expected):
    run, leased, _, _ = job
    scanner_job = run.jobs.get()
    scanner_job.scanner = "osv"
    scanner_job.profile = {**scanner_job.profile, "id": "osv-offline-lockfiles-v2"}
    scanner_job.save(update_fields=["scanner", "profile"])
    monkeypatch.setattr(execution, "source_check_report", lambda *args: (rows, coverage))
    execution.store_report(leased["attempt_id"], b"{}")
    result = execution.finalize(leased["attempt_id"], {"exit_code": 128, "outcome": "completed"})
    assert result["status"] == expected
    assert JobAttempt.objects.get(id=leased["attempt_id"]).exit_code == 128
