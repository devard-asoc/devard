"""Registration records alone never authorize a machine."""

import pytest
from core.models import AuditEvent, Membership, Organization, OrganizationMembership
from core.project_services import create_project
from core.runner_identities import DAST, STATIC, usable
from core.runner_models import RunnerIdentity
from django.contrib.auth.hashers import is_password_usable
from rest_framework.test import APIClient

from tests.integration.test_runner_enrollment import exchange

pytestmark = pytest.mark.django_db(transaction=True)


def human(user):
    client = APIClient()
    client.force_authenticate(user)
    return client


@pytest.fixture
def project_users(django_user_model):
    owner, reviewer, maintainer = [
        django_user_model.objects.create_user(username=name)
        for name in ("owner", "reviewer", "maintainer")
    ]
    org = Organization.objects.create(name="Test")
    OrganizationMembership.objects.create(user=owner, organization=org, role="owner")
    project = create_project(owner, org.id, "New project")
    Membership.objects.create(project=project, user=reviewer, role="security_approver")
    Membership.objects.create(project=project, user=maintainer, role="maintainer")
    return project, owner, reviewer, maintainer


def test_defaults_are_separate_and_inert(project_users):
    project, owner, reviewer, _ = project_users
    other = create_project(owner, project.organization_id, "Another project")
    assert RunnerIdentity.objects.filter(project=other).count() == 2
    assert AuditEvent.objects.filter(project=project, action="runner.reserved").count() == 2
    base = f"/api/v1/projects/{project.pk}/runners"
    rows = human(reviewer).get(base).data["results"]
    assert len(rows) == 2
    assert {frozenset(r["scanners"]) for r in rows} == {frozenset(STATIC), frozenset(DAST)}
    for row in rows:
        assert row["admission"] == "unbound" and not row["usable"] and not row["can_decide"]
        assert row["last_seen_at"] is None
        assert not is_password_usable(RunnerIdentity.objects.get(pk=row["id"]).token_sha256)
        assert human(owner).post(f"{base}/{row['id']}/rotate", {}, format="json").status_code == 400
        assert "token" not in row
    mixed = {"name": "mixed", "scanners": ["semgrep", "zap"]}
    assert human(owner).post(base, mixed, format="json").status_code == 400


@pytest.mark.parametrize("via_grant", [True, False])
def test_independent_security_approval_both_paths(project_users, via_grant):
    project, owner, reviewer, maintainer = project_users
    base = f"/api/v1/projects/{project.pk}"
    slot = RunnerIdentity.objects.get(project=project, name="DAST Runner")
    payload = {"name": "Fixture", "scanners": ["zap"]}
    if via_grant:
        issued = human(owner).post(base + "/runner-enrollments", payload, format="json")
        response = exchange(issued.data["token"])
    else:
        response = human(owner).post(base + "/runners", payload, format="json")
    assert response.status_code == 201
    assert str(response.data["runner"]["id"]) == str(slot.id)
    assert RunnerIdentity.objects.filter(project=project).count() == 2
    assert response.data["runner"]["admission"] == "pending"
    worker = APIClient()
    worker.credentials(HTTP_AUTHORIZATION="Bearer " + response.data["token"])

    def ready():
        return worker.post("/api/v1/internal/runner/connection", {}, format="json").data["ready"]

    assert not ready()
    uri = f"{base}/runners/{slot.id}/admission"
    body = {"action": "approve", "reason": "Independent review"}
    assert human(maintainer).post(uri, body, format="json").status_code == 403
    # A second role must never allow the registrant to authorize the same worker.
    Membership.objects.create(project=project, user=owner, role="security_approver")
    assert human(owner).post(uri, body, format="json").status_code == 403
    rows = human(reviewer).get(base + "/runners").data["results"]
    assert [r["id"] for r in rows if r["can_decide"]] == [slot.id]
    assert human(reviewer).post(uri, body, format="json").status_code == 200
    assert ready()
    assert human(reviewer).post(uri, body, format="json").status_code == 400
    Membership.objects.filter(project=project, user=reviewer).delete()
    assert not ready()
    assert human(reviewer).post(uri, body, format="json").status_code == 404


def test_old_self_approval_and_rotation_fail_closed(project_users):
    project, owner, reviewer, _ = project_users
    base = f"/api/v1/projects/{project.pk}/runners"
    response = human(owner).post(base, {"name": "Old", "scanners": ["nikto"]}, format="json")
    row = RunnerIdentity.objects.get(pk=response.data["runner"]["id"])
    row.admitted_by = owner
    row.admission = "approved"
    row.save()
    assert not usable(row)
    uri = f"{base}/{row.id}"
    body = {"action": "approve", "reason": "Independent review"}
    assert human(reviewer).post(uri + "/admission", body, format="json").status_code == 200
    assert human(owner).post(uri + "/rotate", {}, format="json").status_code == 200
    row.refresh_from_db()
    assert not usable(row) and row.admission == "pending" and row.admitted_by is None
    body["action"] = "reject"
    assert human(reviewer).post(uri + "/admission", body, format="json").status_code == 200
    assert human(owner).post(uri + "/rotate", {}, format="json").status_code == 400
    row.refresh_from_db()
    assert row.admission == "rejected" and not usable(row)


def test_static_enrollment_keeps_manager_policy(project_users):
    project, owner, reviewer, maintainer = project_users
    slot = RunnerIdentity.objects.get(project=project, name="Static Runner")
    base = f"/api/v1/projects/{project.pk}"
    grant = human(owner).post(
        base + "/runner-enrollments", {"name": "Static", "scanners": ["syft"]}, format="json"
    )
    res = exchange(grant.data["token"])
    assert str(res.data["runner"]["id"]) == str(slot.id)
    uri = f"{base}/runners/{slot.id}/admission"
    body = {"action": "approve", "reason": "Fixture review"}
    assert human(reviewer).post(uri, body, format="json").status_code == 403
    assert human(maintainer).post(uri, body, format="json").status_code == 200
    slot.refresh_from_db()
    assert usable(slot) and slot.scanners == ["syft"]


def test_registration_failure_rolls_back_creation(project_users, monkeypatch):
    from core import runner_identities
    from core.models import Project

    project, owner, _, _ = project_users
    original = runner_identities.reserve_project_runners

    def fail_after_registration(new_project, actor):
        original(new_project, actor)
        raise RuntimeError("test rollback")

    monkeypatch.setattr(runner_identities, "reserve_project_runners", fail_after_registration)
    with pytest.raises(RuntimeError, match="test rollback"):
        create_project(owner, project.organization_id, "Incomplete")
    assert not Project.objects.filter(name="Incomplete").exists()
    assert RunnerIdentity.objects.count() == 2
    assert AuditEvent.objects.filter(action="runner.reserved").count() == 2
