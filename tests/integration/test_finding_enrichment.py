"""Permissions, concurrency and historical evidence for enriched finding cards."""

# ruff: noqa: F811

import pytest
from core import execution
from core.models import Finding, FindingAssessmentChange, Membership
from rest_framework.test import APIClient

from tests.integration.test_execution import job  # noqa: F401
from tests.unit.test_semgrep import report, result

pytestmark = pytest.mark.django_db


def prepare(job):
    run, lease, user, viewer = job
    execution.store_report(lease["attempt_id"], report([result()]))
    execution.finalize(lease["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    return run, Finding.objects.get(), user, viewer


def payload(**changes):
    return {
        "assignee_id": None,
        "team": "Platform",
        "due_at": None,
        "environment": "unknown",
        "exposure": "unknown",
        "business_impact": "unknown",
        "reachability": "unknown",
        "confidence": "unknown",
        "expected_revision": 0,
        "reason": "Assigned during security review.",
        **changes,
    }


def test_historical_finding_gets_guidance_and_scanner_evidence(job):
    run, finding, user, viewer = prepare(job)
    client = APIClient()
    client.force_authenticate(user)
    response = client.get(f"/api/v1/findings/{finding.id}/enrichment")
    assert response.status_code == 200, response.data
    data = response.data
    assert data["guidance"]["after"] is None
    primary, original = data["knowledge"]["entries"]
    assert primary["identifier"] == "CWE-95" and primary["language"] == "ru"
    assert original["language"] == "en"
    assert primary["url"] == original["url"] == "https://cwe.mitre.org/data/definitions/95.html"
    assert primary["impacts"] and primary["mitigations"]
    assert data["evidence"][0]["scanner"] == "semgrep"
    assert data["coverage"][0]["run_id"] == str(run.id)
    assert data["priority"]["unknown"]
    assert data["assessment"]["revision"] == 0
    client.force_authenticate(viewer)
    response = client.get(f"/api/v1/findings/{finding.id}/enrichment")
    assert response.status_code == 200
    assert not response.data["source_access"] and not response.data["dataflows"]
    assert response.data["assessment"]["candidates"] == []
    assert response.data["knowledge"] == data["knowledge"]
    assert "demo.py" not in str(data["knowledge"]) and "eval(value)" not in str(data["knowledge"])
    assert (
        client.get(
            f"/api/v1/findings/{finding.id}/source",
            {"snapshot_id": str(run.snapshot_id), "path": "demo.py", "line": 1},
        ).status_code
        == 403
    )


def test_assignment_is_authorized_versioned_and_audited(job):
    _, finding, user, viewer = prepare(job)
    client = APIClient()
    client.force_authenticate(viewer)
    url = f"/api/v1/findings/{finding.id}/assessment"
    assert client.post(url, payload(assignee_id=user.id), format="json").status_code == 403
    client.force_authenticate(user)
    response = client.post(url, payload(assignee_id=user.id), format="json")
    assert response.status_code == 201, response.data
    assert response.data["assignee"] == user.username and response.data["revision"] == 1
    assert FindingAssessmentChange.objects.count() == 1
    assert client.post(url, payload(assignee_id=user.id), format="json").status_code == 409
    # Developers can assign work but risk assertions require an analyst.
    risk = payload(assignee_id=user.id, exposure="external", expected_revision=1)
    assert client.post(url, risk, format="json").status_code == 403
    assert FindingAssessmentChange.objects.count() == 1
    Membership.objects.filter(user=user).update(role="security_analyst")
    response = client.post(url, risk, format="json")
    assert response.status_code == 201
    enrichment = client.get(f"/api/v1/findings/{finding.id}/enrichment").data
    assert any(f["name"] == "Внешняя доступность" for f in enrichment["priority"]["factors"])
    assert enrichment["assessment"]["history"][0]["reason"] == risk["reason"]


def test_source_step_is_bound_to_finding_and_snapshot(job):
    run, finding, user, _ = prepare(job)
    client = APIClient()
    client.force_authenticate(user)
    url = f"/api/v1/findings/{finding.id}/source"
    query = {"snapshot_id": str(run.snapshot_id), "path": "demo.py", "line": 1}
    response = client.get(url, query)
    assert response.status_code == 200
    assert response.data["source_context"]["lines"] == ["eval(value)"]
    assert client.get(url, {**query, "path": "../outside"}).status_code == 400
    assert client.get(url, {**query, "snapshot_id": "invalid"}).status_code == 400


def test_semgrep_trace_and_linked_evidence_are_available_with_source_access(job):
    import json

    from core.finding_lifecycle_models import CorrelationLink

    run, lease, user, viewer = job
    native = json.loads(report([result()]))
    native["results"][0]["extra"]["dataflow_trace"] = {
        "taint_source": ["CliLoc", [{"path": "/input/demo.py", "start": {"line": 1}}, "source"]],
        "taint_sink": ["CliLoc", [{"path": "/input/demo.py", "start": {"line": 1}}, "sink"]],
    }
    execution.store_report(lease["attempt_id"], json.dumps(native).encode())
    execution.finalize(lease["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    finding = Finding.objects.get()
    other = Finding.objects.create(
        project=finding.project,
        title="Related observation",
        rule_id="other",
        path="demo.py",
        severity="medium",
        fingerprint="a" * 64,
    )
    CorrelationLink.objects.create(
        left=finding,
        right=other,
        kind="confirmed",
        active=True,
        reason="Confirmed in test evidence",
        updated_by=user,
    )
    client = APIClient()
    client.force_authenticate(user)
    data = client.get(f"/api/v1/findings/{finding.id}/enrichment").data
    assert data["dataflows"][0]["steps"] == [
        {"path": "demo.py", "line": 1, "role": "source"},
        {"path": "demo.py", "line": 1, "role": "sink"},
    ]
    assert data["related_evidence"][0]["finding_id"] == str(other.id)
    assert data["related_evidence"][0]["kind"] == "confirmed"
    client.force_authenticate(viewer)
    assert client.get(f"/api/v1/findings/{finding.id}/enrichment").data["dataflows"] == []


def test_fix_merge_request_is_versioned_validated_and_preserved_for_older_clients(job):
    _, finding, user, viewer = prepare(job)
    client = APIClient()
    client.force_authenticate(user)
    url = f"/api/v1/findings/{finding.id}/assessment"
    link = "https://gitlab.example/team/app/-/merge_requests/42"
    response = client.post(url, payload(fix_merge_request=link), format="json")
    assert response.status_code == 201, response.data
    assert response.data["fix_merge_request"] == link
    # Clients using the earlier payload retain the existing link.
    response = client.post(url, payload(team="Application", expected_revision=1), format="json")
    assert response.status_code == 201 and response.data["fix_merge_request"] == link
    for invalid in [
        "javascript:alert(1)",
        "https://user:password@gitlab.example/team/app/-/merge_requests/42",
        "https://gitlab.example/team/app/-/merge_requests/42?token=secret",
    ]:
        response = client.post(
            url, payload(fix_merge_request=invalid, expected_revision=2), format="json"
        )
        assert response.status_code == 400
    client.force_authenticate(viewer)
    assert (
        client.post(
            url,
            payload(fix_merge_request=link, expected_revision=2, team="Different"),
            format="json",
        ).status_code
        == 403
    )
