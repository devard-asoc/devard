"""Run timeline regression tests using recorded, synthetic reports only."""

from collections import defaultdict
from datetime import datetime, timedelta

import pytest
from core import execution, scan_journal
from core.models import (
    GateEvaluation,
    JobAttempt,
    OutboxEvent,
    PolicyVersion,
    RepositoryConnection,
    ScannerJob,
    SourceImport,
)
from django.utils import timezone
from rest_framework.test import APIClient

from tests.integration.test_dashboard import client, validate
from tests.integration.test_execution import job as job
from tests.unit.test_semgrep import report, result

pytestmark = pytest.mark.django_db


def read(run, user):
    response = client(user).get(f"/api/v1/scan-runs/{run.id}/journal")
    assert response.status_code == 200
    assert "no-store" in response["Cache-Control"]
    validate("ScanJournalData", response)
    data = response.json()
    assert data["stream_id"] == str(run.id)
    entries = data["entries"]
    assert [e["seq"] for e in entries] == list(range(1, len(entries) + 1))
    dates = [datetime.fromisoformat(e["at"]) for e in entries]
    assert dates == sorted(dates)
    return data


def test_complete_scan_progress_report_and_gate_in_one_stable_timeline(job):
    run, lease, user, _ = job
    attempt_id = lease["attempt_id"]
    for stage in ("inputs_ready", "analyzing", "analyzing"):
        execution.heartbeat(attempt_id, {"stage": stage})
    raw = report([result()])
    execution.store_report(attempt_id, raw)
    execution.finalize(attempt_id, {"outcome": "completed", "exit_code": 0})
    GateEvaluation.objects.create(
        run=run,
        policy=PolicyVersion.objects.create(version="test", document={}),
        actor=user,
        evaluated_at=timezone.now(),
        status="fail",
        inputs={"token": "never-include"},
        reasons=["never-include"],
    )
    data = read(run, user)
    assert data == read(run, user)
    assert not data["partial_history"]
    rows = data["entries"]
    assert [e["status"] for e in rows if e["kind"] == "progress"] == ["inputs_ready", "analyzing"]
    assert [e["status"] for e in rows if e["kind"] == "job"] == ["queued", "running", "succeeded"]
    assert [e["status"] for e in rows if e["kind"] == "run"] == [
        "queued",
        "running",
        "processing",
        "completed",
    ]
    assert [e["status"] for e in rows if e["kind"] == "attempt"] == [
        "leased",
        "running",
        "collecting",
        "succeeded",
    ]
    assert next(e for e in rows if e["kind"] == "artifact")["size_bytes"] == len(raw)
    assert next(e for e in rows if e["kind"] == "findings")["count"] == 1
    assert rows[-1]["kind"] == "gate" and rows[-1]["status"] == "fail"
    assert rows[0]["kind"] == "snapshot"
    end = next(e for e in rows if e["kind"] == "attempt" and e["status"] == "succeeded")
    assert end["exit_code"] == 0 and end["duration_ms"] >= 0
    assert end["runner"].startswith("#") and end["attempt_id"] == attempt_id
    assert all(
        secret not in str(data)
        for secret in (
            "never-include",
            "runner-a",
            "demo.py",
            "eval(value)",
            lease["capability"],
        )
    )


def test_retry_has_two_separate_wait_intervals_and_cancelled_attempt(job):
    run, first, user, _ = job
    run.jobs.update(max_attempts=2)
    JobAttempt.objects.filter(id=first["attempt_id"]).update(
        lease_expires_at=timezone.now() - timedelta(seconds=1)
    )
    second = execution.lease("runner-b")
    execution.cancel(user, run.id)
    rows = read(run, user)["entries"]
    attempts = [e for e in rows if e["kind"] == "attempt"]
    assert [(e["attempt"], e["status"]) for e in attempts] == [
        (1, "leased"),
        (1, "timed_out"),
        (2, "leased"),
        (2, "cancelled"),
    ]
    assert attempts[1]["diagnostic_code"] == "lease_expired"
    assert attempts[2]["attempt_id"] == second["attempt_id"]
    assert attempts[2]["runner"] != attempts[0]["runner"]
    jobs = [e for e in rows if e["kind"] == "job"]
    assert [e["status"] for e in jobs] == ["queued", "running", "queued", "running", "cancelled"]
    for queue, start in [(jobs[0], jobs[1]), (jobs[2], jobs[3])]:
        diff = datetime.fromisoformat(start["at"]) - datetime.fromisoformat(queue["at"])
        assert start["wait_ms"] == diff // timedelta(milliseconds=1)


def test_import_dependency_failure_and_untrusted_metadata(job):
    run, lease, user, _ = job
    repo = RepositoryConnection.objects.create(
        project=run.project, remote_project_id=1, allowed_refs=[], verified_at=timezone.now()
    )
    source = SourceImport.objects.create(
        project=run.project,
        connection=repo,
        connection_revision=1,
        created_by=user,
        ref="PRIVATE",
    )
    SourceImport.objects.filter(pk=source.id).update(run=run, status="completed")
    dependency = ScannerJob.objects.create(run=run, scanner="syft", status="blocked")
    ScannerJob.objects.create(run=run, scanner="grype", status="blocked", depends_on=dependency)
    ScannerJob.objects.create(run=run, scanner="PRIVATE", diagnostic_code="PRIVATE")
    for payload in [
        {"attempt_id": lease["attempt_id"], "stage": ["PRIVATE"]},
        {"attempt_id": lease["attempt_id"], "stage": "codeql_setup"},
        {"attempt_id": lease["attempt_id"], "stage": "analyzing", "raw": "PRIVATE"},
        {"attempt_id": "PRIVATE", "stage": "analyzing"},
        [],
    ]:
        OutboxEvent.objects.create(run=run, kind="job.progress", payload=payload)
    execution.finalize(
        lease["attempt_id"],
        {
            "outcome": "failed",
            "exit_code": 0,
            "report_issue": "report_invalid_json",
        },
    )
    rows = read(run, user)["entries"]
    assert not any(e["kind"] == "progress" for e in rows)
    assert "PRIVATE" not in str(rows)
    assert [e["status"] for e in rows if e["kind"] == "import"] == ["queued", "completed"]
    blocked = next(e for e in rows if e.get("scanner") == "grype")
    assert blocked["depends_on"] == "syft" and blocked["status"] == "blocked"
    failure = next(e for e in rows if e["kind"] == "attempt" and e["status"] == "failed")
    assert failure["diagnostic_code"] == "report_invalid_json" and failure["exit_code"] == 0


def test_access_requires_logs_permission_and_project_membership(job, django_user_model):
    run, _, _, viewer = job
    url = f"/api/v1/scan-runs/{run.id}/journal"
    assert APIClient().get(url).status_code in (401, 403)
    assert client(viewer).get(url).status_code == 403
    stranger = django_user_model.objects.create_user(username="stranger")
    assert client(stranger).get(url).status_code == 404


def test_old_run_uses_stored_events_without_inventing_queue_time(job, monkeypatch):
    run, lease, user, _ = job
    execution.finalize(lease["attempt_id"], {"outcome": "failed", "exit_code": 3})
    monkeypatch.setattr(scan_journal, "history", lambda *_: defaultdict(list))
    data = read(run, user)
    assert data["partial_history"]
    rows = data["entries"]
    assert [e["status"] for e in rows if e["kind"] == "job"] == ["created"]
    assert [e["status"] for e in rows if e["kind"] == "run"] == [
        "created",
        "queued",
        "running",
        "failed",
    ]
    attempt = next(e for e in rows if e["kind"] == "attempt" and e["status"] == "failed")
    assert attempt["exit_code"] == 3 and attempt["diagnostic_code"] == "runner_error"
    assert all("wait_ms" not in e for e in rows if e["kind"] != "run")


def test_recorded_skips_and_zero_findings_require_evidence(job):
    run, lease, user, _ = job
    run.profile["ci_not_applicable"] = ["codeql", "semgrep", "PRIVATE"]
    run.save(update_fields=["profile"])
    execution.store_report(lease["attempt_id"], report())
    before = read(run, user)["entries"]
    assert not any(e["kind"] == "findings" for e in before)
    assert [e["scanner"] for e in before if e["status"] == "skipped"] == ["codeql"]
    assert (
        next(e for e in before if e["status"] == "skipped")["diagnostic_code"] == "not_applicable"
    )
    execution.finalize(lease["attempt_id"], {"outcome": "completed", "exit_code": 0})
    after = read(run, user)["entries"]
    assert [e["count"] for e in after if e["kind"] == "findings"] == [0]


def test_live_queue_and_dependency_wait_are_separate(job):
    run, _, user, _ = job
    dependency = ScannerJob.objects.create(run=run, scanner="syft")
    scanner = ScannerJob.objects.create(
        run=run, scanner="grype", status="blocked", depends_on=dependency
    )
    before = read(run, user)["entries"]
    assert next(e for e in before if e.get("scanner") == "syft")["wait_ms"] >= 0
    assert next(e for e in before if e.get("scanner") == "grype")["wait_ms"] >= 0
    scanner.status = "queued"
    scanner.save(update_fields=["status"])
    after = read(run, user)["entries"]
    states = [e for e in after if e.get("scanner") == "grype"]
    assert [e["status"] for e in states] == ["blocked", "queued"]
    assert states[0]["wait_ms"] >= 0 and states[1]["wait_ms"] >= 0
