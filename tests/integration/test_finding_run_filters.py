"""One finding can have different evidence in separate runs or scanner jobs."""

import pytest
from core.models import (
    Artifact,
    CodeQLLocation,
    Finding,
    Observation,
    Occurrence,
    PersonalCodeQLJob,
    ScanRun,
)
from django.utils import timezone
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db


def observe(run, finding, scanner, severity, line):
    task = run.jobs.create(scanner=scanner, status="succeeded")
    attempt = task.attempts.create(
        status="succeeded",
        runner_id="fixture",
        fencing_token=1,
        lease_expires_at=timezone.now(),
        hard_deadline=timezone.now(),
    )
    artifact = Artifact.objects.create(
        attempt=attempt, object_key="fixture", sha256="a" * 64, size=1
    )
    observation = Observation.objects.create(
        attempt=attempt,
        artifact=artifact,
        result_index=0,
        severity=severity,
        original_severity=severity,
        provenance={"scanner": scanner},
        location={"start_line": line, "cwes": [f"CWE-{line}"]},
    )
    Occurrence.objects.create(finding=finding, snapshot=run.snapshot, observation=observation)


def test_run_filters_use_only_matching_observations(job):
    run, _, user, viewer = job
    finding = Finding.objects.create(
        project=run.project,
        title="Example",
        path="manifest",
        rule_id="demo",
        severity="high",
        fingerprint="a" * 64,
    )
    observe(run, finding, "grype", "low", 11)
    observe(run, finding, "trivy", "medium", 22)
    later = ScanRun.objects.create(
        project=run.project,
        snapshot=run.snapshot,
        created_by=user,
        idempotency_key="later",
        request_sha256="b" * 64,
        profile=run.profile,
    )
    observe(later, finding, "osv", "high", 33)
    CodeQLLocation.objects.create(
        job=PersonalCodeQLJob.objects.create(snapshot=run.snapshot, owner=user),
        finding=finding,
        cwes=["CWE-44"],
        start_line=44,
    )
    client = APIClient()
    client.force_authenticate(viewer)
    endpoint = f"/api/v1/projects/{run.project_id}/findings"

    def results(**params):
        response = client.get(endpoint, params)
        assert response.status_code == 200
        return response.data["results"]

    (project_row,) = results()
    assert project_row["severity"] == "high"
    assert project_row["scanners"] == ["codeql", "grype", "osv", "trivy"]
    (run_row,) = results(run_id=run.id)
    assert run_row["scanners"] == ["grype", "trivy"]
    assert run_row["cwes"] == ["CWE-11", "CWE-22"]
    (single,) = results(run_id=run.id, scanner="grype", source="sca", severity="low", q="CWE-11")
    assert single["scanners"] == ["grype"]
    assert single["cwes"] == ["CWE-11"]
    assert single["start_line"] == 11
    assert single["severity"] == "low"
    for filters in [
        {"scanner": "osv"},
        {"scanner": "codeql"},
        {"source": "sast"},
        {"source": "dast"},
        {"q": "CWE-33"},
        {"q": "CWE-44"},
        {"scanner": "trivy", "q": "CWE-11"},
        {"scanner": "grype", "severity": "medium"},
    ]:
        assert results(run_id=run.id, **filters) == []
    finding.status = "resolved"
    finding.save(update_fields=["status"])
    assert results(run_id=run.id, active_only="true") == []
    assert len(results(run_id=run.id, status="resolved")) == 1
    assert client.get(endpoint, {"run_id": "bad"}).status_code == 400
