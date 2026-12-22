"""Journal readers only see their permitted stream, including failures before a run."""

import uuid

import pytest
from core.dast_models import DastRun, DastTarget
from core.models import (
    Membership,
    Organization,
    PersonalCodeQLJob,
    Project,
    RegistryImport,
    RepositoryConnection,
    ScanRun,
    SourceImport,
    SourceSnapshot,
)
from core.tracker_models import SonarSubmission
from django.utils import timezone
from rest_framework.test import APIClient

pytestmark = pytest.mark.django_db


@pytest.fixture
def journals(django_user_model, settings):
    user = django_user_model.objects.create_user(username="developer")
    viewer = django_user_model.objects.create_user(username="viewer")
    org = Organization.objects.create(name="Test")
    project = Project.objects.create(name="One", organization=org)
    other = Project.objects.create(name="Two", organization=org)
    for item in (project, other):
        Membership.objects.create(user=user, project=item, role="developer")
    Membership.objects.create(user=viewer, project=project, role="viewer")
    settings.CODEQL_PERSONAL_OWNER = str(user.pk)
    settings.CODEQL_PERSONAL_PROJECTS = {str(project.pk), str(other.pk)}

    def make_run(parent):
        snapshot = SourceSnapshot.objects.create(project=parent, uploaded_by=user, manifest=[])
        return ScanRun.objects.create(
            project=parent, snapshot=snapshot, created_by=user, profile={}
        )

    run, other_run = make_run(project), make_run(other)
    # Reuse the UUID across tables to ensure lookups bind to stream kind as well as id.
    uid = uuid.uuid4()
    sensitive = {"private-input": "private-input"}
    target = DastTarget.objects.create(project=project, created_by=user)
    dast = DastRun.objects.create(
        id=uid, target=target, target_revision=1, created_by=user, scanner="zap", profile=sensitive
    )
    personal = PersonalCodeQLJob.objects.create(
        id=uid, snapshot=run.snapshot, owner=user, diagnostic="private-input", report=sensitive
    )
    sonar = SonarSubmission.objects.create(
        id=uid, run=run, requested_by=user, request_key=uuid.uuid4(), ci_evidence=sensitive
    )
    connection = RepositoryConnection.objects.create(
        project=project, remote_project_id=1, allowed_refs=["main"], verified_at=timezone.now()
    )
    source = SourceImport.objects.create(
        id=uid,
        project=project,
        connection=connection,
        connection_revision=1,
        created_by=user,
        ref="private-input",
        review_context=sensitive,
    )
    registry = RegistryImport.objects.create(
        id=uid, project=project, created_by=user, reference="private-input"
    )
    routes = {
        "dast": (dast, "projects/{}/dast/runs", "running", "failed"),
        "personal": (personal, "projects/{}/codeql", "running", "completed"),
        "import": (source, "projects/{}/source-imports", "resolving", "failed"),
        "registry": (registry, "projects/{}/registry-imports", "running", "failed"),
        "sonar": (sonar, "scan-runs/{}/sonar/submissions", "running", "submitted"),
    }
    urls = {}
    for kind, (row, route, active, terminal) in routes.items():
        rows = type(row).objects.filter(pk=uid)
        rows.update(status=active)
        extra = {"diagnostic_code": "ref_not_found"} if kind == "import" else {}
        rows.update(status=terminal, finished_at=timezone.now(), **extra)
        parent, wrong = (run, other_run) if kind == "sonar" else (project, other)
        path = f"/api/v1/{route}/{uid}/journal"
        urls[kind] = (path.format(parent.pk), path.format(wrong.pk), [row.status, active, terminal])
    return user, viewer, uid, urls


def test_scoped_chronology_and_pre_run_failure(journals):
    user, _, uid, urls = journals
    client = APIClient()
    client.force_authenticate(user)
    for kind, (path, wrong_parent, statuses) in urls.items():
        response = client.get(path)
        assert response.status_code == 200
        assert response["Cache-Control"] == "private, no-store"
        assert b"private-input" not in response.content
        data = response.json()
        assert data["stream_id"] == str(uid)
        assert not data["partial_history"]
        entries = data["entries"]
        assert [event["status"] for event in entries] == statuses
        assert {event["kind"] for event in entries} == {kind}
        if kind == "import":
            assert entries[-1]["diagnostic_code"] == "ref_not_found"
        assert client.get(wrong_parent).status_code == 404
        assert client.post(path, {}).status_code == 405


def test_journal_requires_log_permission_and_personal_job_ownership(journals, settings):
    user, viewer, uid, urls = journals
    client = APIClient()
    client.force_authenticate(viewer)
    for path, _, _ in urls.values():
        assert client.get(path).status_code == 403
    Membership.objects.filter(user=viewer).delete()
    for path, _, _ in urls.values():
        assert client.get(path).status_code == 404

    client.force_authenticate(user)
    personal_path = urls["personal"][0]
    PersonalCodeQLJob.objects.filter(pk=uid).update(owner=viewer)
    assert client.get(personal_path).status_code == 404
    settings.CODEQL_PERSONAL_PROJECTS = set()
    assert client.get(personal_path).status_code == 403
