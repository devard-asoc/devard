import json
from datetime import timedelta
from pathlib import Path

import pytest
from core import execution
from core.events import read_batch, wire_event
from core.models import JobAttempt, OutboxEvent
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
    assert [(e["stage"], e["language"]) for e in attempt["progress"]] == [
        ("codeql_database", "java"), ("codeql_queries", "java"), ("codeql_database", "python")
    ]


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
