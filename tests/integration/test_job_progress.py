import json
from datetime import timedelta
from pathlib import Path

import pytest
from core import execution
from core.events import read_batch, wire_event
from core.models import JobAttempt, OutboxEvent, ScanLogEvent
from django.contrib.auth import get_user_model
from django.utils import timezone
from jsonschema import Draft202012Validator, FormatChecker
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job
from tests.unit.test_semgrep import report

pytestmark = pytest.mark.django_db


def beat(lease, payload):
    return APIClient().post(
        f"/api/v1/internal/runner/attempts/{lease['attempt_id']}/heartbeat",
        payload,
        format="json",
        HTTP_AUTHORIZATION="Bearer " + lease["capability"],
    )


def jobs(run, user):
    client = APIClient()
    client.force_authenticate(user)
    return client.get(f"/api/v1/scan-runs/{run.id}/jobs")


def report_failure(lease, payload):
    return APIClient().post(
        f"/api/v1/internal/runner/attempts/{lease['attempt_id']}/finalize",
        payload,
        format="json",
        HTTP_AUTHORIZATION="Bearer " + lease["capability"],
    )


@pytest.mark.parametrize("issue", sorted(execution.REPORT_ISSUES))
def test_report_failures_remain_failed_even_with_exit_zero(job, issue):
    run, lease, _, viewer = job
    assert lease["report_diagnostics"] is True
    assert lease["report_diagnostics_v2"] is True
    payload = {"outcome": "failed", "exit_code": 0, "report_issue": issue}
    schema = json.loads(Path("packages/contracts/finalize.schema.json").read_bytes())
    Draft202012Validator(schema).validate(payload)
    assert report_failure(lease, payload).status_code == 200
    item = jobs(run, viewer).json()["results"][0]
    assert item["coverage"] == "error" and item["status"] == "failed"
    assert item["attempt"]["exit_code"] == 0 and item["attempt"]["diagnostic_code"] == issue
    event = ScanLogEvent.objects.get(
        stream="run", stream_id=run.id, kind="attempt", subject_id=lease["attempt_id"], status="failed"
    )
    assert event.diagnostic_code == issue
    assert "semgrep_coverage" not in item["attempt"]


def test_report_issue_never_accepts_untrusted_text_or_simulates_success(job):
    _, lease, _, _ = job
    schema = json.loads(Path("packages/contracts/finalize.schema.json").read_bytes())
    for issue, outcome in [
        (["secret"], "failed"), ("secret", "failed"), (None, "failed"),
        ("report_rejected", "completed"), ("report_invalid_json", "timed_out"),
    ]:
        payload = {"outcome": outcome, "exit_code": 0, "report_issue": issue}
        assert not Draft202012Validator(schema).is_valid(payload)
        assert report_failure(lease, payload).status_code == 400
    assert JobAttempt.objects.get(pk=lease["attempt_id"]).status == "leased"


@pytest.mark.django_db(transaction=True)
def test_progress_replays_once_per_milestone_and_preserves_report_permissions(job):
    run, lease, user, viewer = job
    for payload in [{}, {"stage": "inputs_ready"}, {"stage": "analyzing"}, {"stage": "analyzing"}]:
        assert beat(lease, payload).status_code == 200
    response = jobs(run, viewer)
    attempt = response.json()["results"][0]["attempt"]
    assert attempt["started_at"] <= attempt["last_heartbeat_at"]
    assert [e["stage"] for e in attempt["progress"]] == ["inputs_ready", "analyzing"]
    assert "capability" not in response.content.decode()
    events = read_batch(viewer.id, run.id, run.project_id, None)
    changes = [event for event in events if event.kind == "job.progress"]
    assert len(changes) == 2
    notification = wire_event(changes[0])
    assert "job.progress" in notification and "attempt_id" not in notification
    assert "inputs_ready" not in notification
    artifact = execution.store_report(lease["attempt_id"], report())
    assert beat(lease, {"stage": "analyzing"}).status_code == 200
    execution.finalize(lease["attempt_id"], {"outcome": "completed", "exit_code": 0})
    data = jobs(run, viewer).json()
    attempt = data["results"][0]["attempt"]
    assert attempt["report_id"] is None
    assert attempt["semgrep_coverage"] == {
        "expected_files": 1, "scanned_files": 1, "error_count": 0, "parse_error_count": 0,
    }
    assert attempt["last_heartbeat_at"] is None
    assert attempt["progress"][-1]["stage"] == "report_received"
    assert str(artifact.id) not in json.dumps(data)
    assert jobs(run, user).json()["results"][0]["attempt"]["report_id"] == str(artifact.id)
    assert jobs(run, get_user_model().objects.create_user(username="other")).status_code == 404
    contract = json.loads(Path("packages/contracts/openapi.json").read_text())
    schema = {"$ref": "#/components/schemas/JobList", "components": contract["components"]}
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(data)


def test_rejects_untrusted_text_wrong_stage_and_spoofed_results(job):
    run, lease, _, _ = job
    for payload in [
        {"stage": "stdout"}, {"stage": "report_received"}, {"stage": "database_ready"},
        {"stage": "codeql_queries", "language": "java"}, {"stage": ["inputs_ready"]},
        {"stage": "analyzing", "log": "PRIVATE"}, {"stage": "analyzing", "language": "python"},
        {"language": "python"}, ["bad"],
    ]:
        assert beat(lease, payload).status_code == 400
    assert not OutboxEvent.objects.filter(run=run, kind="job.progress").exists()
    assert JobAttempt.objects.get(id=lease["attempt_id"]).status == "leased"


def test_codeql_per_language_events_stop_at_the_last_observed_stage_on_failure(job):
    run, lease, _, viewer = job
    run.jobs.update(scanner="codeql")
    for value in [None, "PRIVATE", {"name": "java"}]:
        assert beat(lease, {"stage": "codeql_database", "language": value}).status_code == 400
    for stage, language in [("database", "java"), ("queries", "java"), ("database", "python")]:
        assert beat(lease, {"stage": "codeql_" + stage, "language": language}).status_code == 200
    execution.finalize(lease["attempt_id"], {"outcome": "failed", "exit_code": 99})
    assert beat(lease, {"stage": "codeql_merge"}).status_code == 409
    attempt = jobs(run, viewer).json()["results"][0]["attempt"]
    assert attempt["status"] == "failed" and attempt["exit_code"] == 99
    assert attempt["diagnostic_code"] == "codeql_out_of_memory"
    assert [(e["stage"], e["language"]) for e in attempt["progress"]] == [
        ("codeql_database", "java"), ("codeql_queries", "java"), ("codeql_database", "python")
    ]


@pytest.mark.parametrize(
    ("scanner", "exit_code", "code"),
    [
        ("codeql", 32, "codeql_no_extracted_code"),
        ("codeql", 33, "codeql_query_timeout"),
        ("codeql", 1, "runner_error"),
        ("semgrep", 99, "runner_error"),
    ],
)
def test_only_codeql_exit_codes_have_codeql_semantics(job, scanner, exit_code, code):
    run, lease, _, viewer = job
    run.jobs.update(scanner=scanner)
    if scanner == "codeql":
        assert beat(lease, {"stage": "codeql_database", "language": "actions"}).status_code == 200
    execution.finalize(lease["attempt_id"], {"outcome": "failed", "exit_code": exit_code})
    attempt = jobs(run, viewer).json()["results"][0]["attempt"]
    assert attempt["status"] == "failed" and attempt["diagnostic_code"] == code
    assert "semgrep_coverage" not in attempt


@pytest.mark.django_db(transaction=True)
def test_semgrep_counters_are_deduplicated_and_never_include_source_messages(job):
    run, lease, _, viewer = job
    attempt_id = lease["attempt_id"]
    report_data = report(
        scanned=["demo.py", "./demo.py"],
        errors=[
            {"type": "Syntax error", "message": "PRIVATE"},
            {"type": ["PartialParsing", [{"path": "PRIVATE"}]]},
            {"message": "SECRET"},
        ],
    )
    execution.store_report(attempt_id, report_data)
    for _ in range(2):
        execution.finalize(attempt_id, {"outcome": "completed", "exit_code": 0})
    rows = OutboxEvent.objects.filter(run=run, kind="job.semgrep_coverage")
    assert rows.count() == 1
    assert "PRIVATE" not in json.dumps(rows.get().payload)
    item = jobs(run, viewer).json()["results"][0]
    assert item["coverage"] == "partial"
    assert item["attempt"]["semgrep_coverage"] == {
        "expected_files": 1, "scanned_files": 1, "error_count": 3, "parse_error_count": 2,
    }
    assert all(x not in json.dumps(item) for x in ("SECRET", "demo.py", "PRIVATE"))
    assert all(e.kind != "job.semgrep_coverage" for e in read_batch(viewer.id, run.id, run.project_id, None))


def test_rejected_semgrep_report_never_gets_coverage_counters(job):
    run, lease, _, viewer = job
    execution.store_report(lease["attempt_id"], report(scanned=["outside.py"]))
    execution.finalize(lease["attempt_id"], {"outcome": "completed", "exit_code": 0})
    item = jobs(run, viewer).json()["results"][0]
    assert item["status"] == "failed"
    assert "semgrep_coverage" not in item["attempt"]


def test_progress_is_scoped_to_one_attempt_and_old_heartbeat_cannot_revive_it(job):
    run, first, _, viewer = job
    run.jobs.update(max_attempts=2)
    assert beat(first, {"stage": "inputs_ready"}).status_code == 200
    JobAttempt.objects.filter(id=first["attempt_id"]).update(
        lease_expires_at=timezone.now() - timedelta(seconds=1)
    )
    second = execution.lease("replacement")
    assert beat(first, {"stage": "analyzing"}).status_code == 409
    assert beat(second, {}).status_code == 200
    attempts = jobs(run, viewer).json()["results"][0]["attempts"]
    assert len(attempts) == 2
    assert attempts[0]["progress"][0]["stage"] == "inputs_ready"
    assert attempts[1]["progress"] == []


def test_capped_lease_does_not_imply_an_exact_heartbeat_time(job):
    run, lease, _, viewer = job
    JobAttempt.objects.filter(id=lease["attempt_id"]).update(
        hard_deadline=timezone.now() + timedelta(seconds=30)
    )
    assert beat(lease, {"stage": "analyzing"}).status_code == 200
    attempt = jobs(run, viewer).json()["results"][0]["attempt"]
    assert attempt["last_heartbeat_at"] is None
    assert attempt["progress"][0]["timestamp"]
