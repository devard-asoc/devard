"""Owner-only GitLab imports through the real API, fetch queue and static planner.

GitLab metadata and exported ZIPs are synthetic. No external service, Git
process, CI pipeline, scanner or target is started.
"""

import hashlib
import json
import zipfile
from types import SimpleNamespace
from urllib.parse import parse_qs

import pytest
import requests
from core import gitlab
from core.models import (
    AuditEvent,
    CICheck,
    DastRun,
    Membership,
    Organization,
    OrganizationMembership,
    RepositoryConnection,
    ScanRun,
    SourceImport,
    SourceSnapshot,
)
from django.utils import timezone

from services.fetcher import __main__ as worker
from tests.integration.test_execution import fixture_project
from tests.integration.test_repositories import api

pytestmark = pytest.mark.django_db(transaction=True)

ORIGIN = "https://gitlab.example.invalid"
TOKEN = "synthetic-read-token"
BRANCH = "release/stable"
HEAD = "4" * 40
HISTORY = "7" * 40
REQUEST = {"ref": BRANCH, "connection_revision": 1, "all_static": True}
SCANNERS = {"semgrep", "gitleaks", "syft", "grype", "trivy", "osv", "checkov", "codeql", "sonar"}


@pytest.fixture
def source(settings, tmp_path, monkeypatch):
    project, actor, viewer = fixture_project(settings, tmp_path)
    owner = OrganizationMembership.objects.create(
        organization=project.organization, user=actor, role="owner"
    )
    settings.CODEQL_CI_PROJECTS = set()
    settings.SOURCE_CHECK_PROJECT_IDS = set()
    settings.TRIVY_PROJECT_IDS = set()
    monkeypatch.setenv("APPSEC_SONAR_CONFIG", str(tmp_path / "sonar.json"))
    settings.GITLAB_CONFIG_PATH = tmp_path / "gitlab.json"
    credential = {
        "platform_project_id": str(project.pk),
        "instance_id": "fixture",
        "project_id": 14,
        "allowed_refs": ["main", "release/*"],
        "token": TOKEN,
    }
    settings.GITLAB_CONFIG_PATH.write_text(
        json.dumps(
            {
                "instances": {"fixture": {"url": ORIGIN}},
                "credentials": {"scoped": credential},
            }
        )
    )
    settings.GITLAB_CONFIG_PATH.chmod(0o600)
    RepositoryConnection.objects.create(
        project=project,
        secret_ref="scoped",
        instance_id="fixture",
        remote_project_id=14,
        repository_path="team/app",
        web_url=ORIGIN + "/team/app",
        default_branch="main",
        verified_at=timezone.now(),
        allowed_refs=credential["allowed_refs"],
    )
    calls, exports = [], []
    remote = {
        "id": 14,
        "path_with_namespace": "team/app",
        "default_branch": "main",
        "visibility": "private",
    }

    def fake_request(session, method, url, **kwargs):
        base = ORIGIN + "/api/v4/projects/14"
        assert method == "GET" and url.startswith(base)
        assert not session.trust_env and session.verify and not kwargs["allow_redirects"]
        assert kwargs["headers"]["PRIVATE-TOKEN"] == TOKEN
        path, _, query = url.removeprefix(base).partition("?")
        calls.append(path)
        if path == "":
            data = remote
        elif path == "/languages":
            data = {"Python": 100.0}
        elif path == "/repository/branches/release%2Fstable":
            data = {"name": BRANCH, "commit": {"id": HEAD}}
        elif path == "/repository/merge_base":
            assert parse_qs(query) == {"refs[]": [HISTORY, HEAD]}
            data = {"id": HISTORY}
        else:
            pytest.fail(f"Unexpected GitLab request: {path}")
        response = requests.Response()
        response.status_code = 200
        response._content = json.dumps(data).encode()
        response._content_consumed = True
        return response

    def fake_export(root, binding, path, sha, check, *, review_ref=None):
        check()
        assert binding["project_id"] == 14 and path == "team/app" and review_ref is None
        exports.append(sha)
        archive = root / "source.zip"
        with zipfile.ZipFile(archive, "w") as output:
            output.writestr("demo.py", "print(2 + 2)\n")
        return archive, "5" * 40

    monkeypatch.setattr(requests.Session, "request", fake_request)
    monkeypatch.setattr(worker, "export", fake_export)
    monkeypatch.setattr(
        worker, "configure_stages", lambda *args: pytest.fail("Unexpected CI stages")
    )
    return SimpleNamespace(
        project=project,
        actor=actor,
        viewer=viewer,
        owner=owner,
        calls=calls,
        exports=exports,
        remote=remote,
    )


def post(source, payload=REQUEST, key="selected-project", *, user=None):
    return api(user or source.actor).post(
        f"/api/v1/projects/{source.project.pk}/source-imports",
        payload,
        format="json",
        HTTP_IDEMPOTENCY_KEY=key,
    )


@pytest.mark.parametrize("historical", [False, True])
def test_owner_import_pins_selected_branch_and_replays_without_a_second_run(source, historical):
    sha = HISTORY if historical else HEAD
    payload = {**REQUEST, "historical": historical, "expected_sha": sha}
    first = post(source, payload)
    assert first.status_code == 202, first.data
    row = SourceImport.objects.get()
    assert row.all_static and row.status == "queued" and row.ref == BRANCH
    assert row.created_by == source.actor and row.project == source.project
    assert not row.run_id and not source.exports
    before = list(source.calls)
    assert post(source, payload).data["id"] == first.data["id"]
    assert post(source, {**payload, "all_static": False}).status_code == 409
    assert source.calls == before

    assert worker.process_one()
    row.refresh_from_db()
    assert row.status == "completed", row.diagnostic_code
    assert source.exports == [sha] and row.commit_sha == sha
    run = ScanRun.objects.get()
    assert row.run == run and run.project == source.project and run.created_by == source.actor
    assert run.snapshot.origin["ref"] == BRANCH and run.snapshot.origin["commit_sha"] == sha
    assert run.snapshot.origin["remote_project_id"] == 14
    if historical:
        assert source.calls.count("/repository/merge_base") == 2
        assert run.snapshot.origin["historical"] and run.profile["preliminary"]
    plan = run.profile["static_plan"]
    expected = dict.fromkeys(SCANNERS, "not_configured")
    expected["semgrep"] = "scheduled"
    assert len(plan) == len(expected)
    assert {item["scanner"]: item["status"] for item in plan} == expected
    detail = api(source.actor).get(f"/api/v1/scan-runs/{run.id}")
    assert detail.status_code == 200 and detail.json()["static_plan"] == plan
    assert list(run.jobs.values_list("scanner", "status")) == [("semgrep", "queued")]
    assert not CICheck.objects.exists() and not DastRun.objects.exists()
    assert TOKEN not in json.dumps([run.snapshot.origin, run.profile])
    before = list(source.calls)
    replay = post(source, payload)
    assert replay.status_code == 202 and replay.data["run_id"] == run.id
    assert not worker.process_one() and source.calls == before and source.exports == [sha]
    assert (
        AuditEvent.objects.filter(
            action="run.all_static_requested", actor=source.actor, resource_id=run.pk
        ).count()
        == 1
    )
    assert (
        SourceImport.objects.count()
        == SourceSnapshot.objects.count()
        == ScanRun.objects.count()
        == 1
    )


@pytest.mark.parametrize("access", ["org_member", "other_org_owner", "superuser", "viewer"])
def test_neither_project_privilege_nor_organization_ownership_alone_is_enough(source, access):
    actor = source.actor
    if access == "viewer":
        actor = source.viewer
        OrganizationMembership.objects.create(
            organization=source.project.organization, user=actor, role="owner"
        )
    else:
        source.owner.delete()
        Membership.objects.create(project=source.project, user=actor, role="owner")
        if access == "org_member":
            OrganizationMembership.objects.create(
                organization=source.project.organization, user=actor, role="member"
            )
        elif access == "other_org_owner":
            OrganizationMembership.objects.create(
                organization=Organization.objects.create(name="Other"), user=actor, role="owner"
            )
        else:
            actor.is_superuser = True
            actor.save(update_fields=["is_superuser"])
    assert post(source, user=actor).status_code == 403
    assert not source.calls and not SourceImport.objects.exists()


@pytest.mark.parametrize(
    "payload",
    [
        {**REQUEST, "ref": "restricted"},
        {**REQUEST, "historical": True},
        {"mr_iid": 5, "mr_ref": "head", "expected_sha": HEAD, "all_static": True},
    ],
)
def test_all_static_cannot_bypass_branch_scope_or_use_an_mr(source, payload):
    assert post(source, payload).status_code == 400
    assert not source.calls and not SourceImport.objects.exists()


def test_revocation_during_branch_lookup_prevents_queueing(source, monkeypatch):
    resolve = gitlab.resolve

    def revoke(*args):
        sha = resolve(*args)
        source.owner.delete()
        return sha

    monkeypatch.setattr(gitlab, "resolve", revoke)
    assert post(source).status_code == 403
    assert not SourceImport.objects.exists()


def test_owner_revoked_before_fetch_cannot_replay_or_download(source):
    assert post(source).status_code == 202
    before = list(source.calls)
    source.owner.delete()
    assert post(source).status_code == 403
    assert worker.process_one()
    row = SourceImport.objects.get()
    assert row.status == "failed" and row.diagnostic_code == "owner_access_revoked"
    assert source.calls == before and not source.exports
    assert not row.run_id and not SourceSnapshot.objects.exists()


def test_owner_revoked_during_export_cannot_publish_a_snapshot(source, monkeypatch):
    assert post(source).status_code == 202
    export = worker.export

    def revoke(*args, **kwargs):
        result = export(*args, **kwargs)
        source.owner.delete()
        return result

    monkeypatch.setattr(worker, "export", revoke)
    assert worker.process_one()
    row = SourceImport.objects.get()
    assert source.exports == [HEAD] and row.status == "failed"
    assert row.diagnostic_code == "owner_access_revoked"
    assert not row.run_id and not SourceSnapshot.objects.exists()


def test_regular_import_keeps_legacy_idempotency_and_project_permissions(source):
    source.owner.delete()
    payload = {"ref": BRANCH}
    first = post(source, payload)
    assert first.status_code == 202
    row = SourceImport.objects.get()
    legacy = json.dumps({**payload, "historical": False}, sort_keys=True).encode()
    assert not row.all_static and row.request_sha256 == hashlib.sha256(legacy).hexdigest()
    assert post(source, payload).data["id"] == row.id
    assert worker.process_one()
    row.refresh_from_db()
    assert row.status == "completed" and "static_plan" not in row.run.profile


@pytest.mark.parametrize(
    "visibility,expected", [("private", "scheduled"), ("public", "private_only")]
)
def test_all_static_obeys_private_only_codeql_scope_without_creating_ci(
    source, settings, visibility, expected
):
    settings.CODEQL_CI_PROJECTS = {"all-private"}
    source.remote["visibility"] = visibility
    assert post(source).status_code == 202
    assert worker.process_one()
    row = SourceImport.objects.get()
    assert row.status == "completed", row.diagnostic_code
    assert row.run.snapshot.origin["visibility"] == visibility
    assert {"scanner": "codeql", "status": expected} in row.run.profile["static_plan"]
    assert row.run.jobs.filter(scanner="codeql").exists() == (visibility == "private")
    assert not CICheck.objects.exists() and not DastRun.objects.exists()


def test_owner_revoked_while_fetcher_resolves_branch_cannot_download(source, monkeypatch):
    assert post(source).status_code == 202
    resolve = worker.resolve

    def revoke(*args):
        sha = resolve(*args)
        source.owner.delete()
        return sha

    monkeypatch.setattr(worker, "resolve", revoke)
    assert worker.process_one()
    row = SourceImport.objects.get()
    assert row.status == "failed" and row.diagnostic_code == "owner_access_revoked"
    assert not source.exports and not row.run_id and not SourceSnapshot.objects.exists()
