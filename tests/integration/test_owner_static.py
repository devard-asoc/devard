"""One project, one snapshot and one manual request for all applicable checks."""

import hashlib
import io
import json
import zipfile
from pathlib import Path

import pytest
from core.models import (
    AuditEvent,
    CICheck,
    DastRun,
    Membership,
    Organization,
    OrganizationMembership,
    OutboxEvent,
    ScanRun,
)
from core.services import upload_snapshot
from core.tracker_models import SonarSubmission
from django.core.files.uploadedfile import SimpleUploadedFile
from rest_framework.test import APIClient

from tests.integration.test_execution import fixture_project
from tests.integration.test_repositories import set_inventory_profile

pytestmark = pytest.mark.django_db
ENGINES = {"semgrep", "gitleaks", "syft", "grype", "trivy", "osv", "checkov", "codeql"}


def install_profiles(settings, tmp_path, project):
    for scanner in ("syft", "grype", "trivy", "osv", "checkov"):
        set_inventory_profile(settings, tmp_path, scanner)
    osv = Path(settings.OSV_PROFILE)
    osv.write_text(
        json.dumps(
            {
                **json.loads(osv.read_text()),
                "database_schema": "osv-ecosystems-zip-v2",
                "database_source": "https://osv-vulnerabilities.storage.googleapis.com/",
            }
        )
    )
    settings.SOURCE_CHECK_PROJECT_IDS = {str(project.id)}
    settings.TRIVY_PROJECT_IDS = {str(project.id)}
    settings.CODEQL_CI_PROJECTS = {"*"}
    settings.SECRETS_HMAC_KEY = "f" * 32
    rules = Path("scanners/adapters/gitleaks/gitleaks.toml")
    secrets = tmp_path / "gitleaks.json"
    secrets.write_text(
        json.dumps(
            {
                **json.loads(Path(settings.SCANNER_PROFILE).read_text()),
                "rules_sha256": hashlib.sha256(rules.read_bytes()).hexdigest(),
                "scanner_version": "8.30.1",
            }
        )
    )
    settings.GITLEAKS_PROFILE = str(secrets)


@pytest.fixture
def owner(settings, tmp_path):
    project, actor, viewer = fixture_project(settings, tmp_path, "1.145.0")
    OrganizationMembership.objects.create(
        user=actor, organization=project.organization, role="owner"
    )
    install_profiles(settings, tmp_path, project)
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("main.py", "print(1)\n")
        archive.writestr("requirements.txt", "demo==1.0.0\n")
        archive.writestr("Dockerfile", "FROM scratch\n")
    snapshot = upload_snapshot(actor, project.id, SimpleUploadedFile("code.zip", data.getvalue()))
    client = APIClient()
    client.force_authenticate(actor)
    return project, actor, viewer, snapshot, client


def submit(owner, key="full-static", **extra):
    project, _, _, snapshot, client = owner
    return client.post(
        f"/api/v1/projects/{project.id}/scan-runs",
        {"snapshot_id": str(snapshot.id), "all_static": True, **extra},
        format="json",
        HTTP_IDEMPOTENCY_KEY=key,
    )


def capabilities(owner):
    project, _, _, _, client = owner
    return client.get(f"/api/v1/projects/{project.id}/scan-capabilities").data["can_run_all_static"]


def decisions(result):
    return {p["scanner"]: p["status"] for p in result.data["static_plan"]}


@pytest.mark.parametrize("orchestration", ["legacy", "temporal"])
def test_owner_zip_schedules_all_eight_scanners_and_explains_sonar(owner, settings, orchestration):
    settings.ORCHESTRATION = orchestration
    project, actor, _, snapshot, client = owner
    assert capabilities(owner)
    reply = submit(owner)
    assert reply.status_code == 201, reply.data
    assert reply.data["analysis_scope"] == "full"
    assert decisions(reply) == {**dict.fromkeys(ENGINES, "scheduled"), "sonar": "gitlab_required"}
    run = ScanRun.objects.get(snapshot=snapshot)
    assert run.orchestration == orchestration
    jobs = {j.scanner: j for j in run.jobs.all()}
    assert set(jobs) == ENGINES
    assert jobs["grype"].depends_on_id == jobs["trivy"].depends_on_id == jobs["syft"].id
    assert jobs["grype"].status == jobs["trivy"].status == "blocked"
    assert jobs["semgrep"].profile["rule_count"] > 300
    assert jobs["codeql"].profile["devard_queries"]["python"]["rules"]
    assert jobs["semgrep"].status == ("blocked" if orchestration == "temporal" else "queued")
    assert not SonarSubmission.objects.exists()
    assert not CICheck.objects.exists() and not DastRun.objects.exists()
    assert submit(owner).status_code == 200
    assert submit(owner, all_static=False).status_code == 409
    assert OutboxEvent.objects.filter(run=run, kind="run.created").count() == 1
    assert (
        AuditEvent.objects.filter(
            actor=actor, project=project, action="run.all_static_requested", resource_id=run.id
        ).count()
        == 1
    )
    settings.CODEQL_CI_PROJECTS = set()
    detail = client.get(f"/api/v1/scan-runs/{run.id}")
    assert decisions(detail) == decisions(reply) == decisions(submit(owner))


def test_gitlab_schedules_nine_checks_with_one_manual_sonar_submission(owner, monkeypatch):
    project, _, _, snapshot, _ = owner
    snapshot.origin = {
        "kind": "gitlab",
        "instance_url": "https://gitlab.example",
        "remote_project_id": 7,
        "ref": "main",
        "visibility": "private",
        "commit_sha": "f" * 40,
    }
    snapshot.save(update_fields=["origin"])
    monkeypatch.setattr(
        "core.sonar_execution.binding",
        lambda p: {
            "origin": "https://sonar.example",
            "project_key": "sample",
            "gitlab_instance_url": "https://gitlab.example",
            "gitlab_project_id": 7,
            "gitlab_ref": "main",
            "organization_id": str(project.organization_id),
            "submission": {
                "server_ref": "demo",
                "image": "sonarsource/sonar-scanner-cli@sha256:" + "1" * 64,
            },
        },
    )
    reply = submit(owner)
    assert reply.status_code == 201, reply.data
    assert decisions(reply) == dict.fromkeys(ENGINES | {"sonar"}, "scheduled")
    assert submit(owner).status_code == 200
    run = ScanRun.objects.get()
    assert run.jobs.count() == 8
    sonar = SonarSubmission.objects.get()
    assert sonar.run_id == run.id and sonar.ci_evidence is None and sonar.status == "queued"
    assert not CICheck.objects.exists() and not DastRun.objects.exists()


def test_private_only_codeql_and_unavailable_source_files_are_explained(owner, settings):
    _, _, _, snapshot, _ = owner
    settings.CODEQL_CI_PROJECTS = {"all-private"}
    snapshot.manifest = [{"path": "README.md", "bytes": 10}]
    snapshot.save(update_fields=["manifest"])
    reply = submit(owner)
    assert reply.status_code == 201, reply.data
    result = decisions(reply)
    assert result["codeql"] == "private_only"
    assert result["osv"] == result["checkov"] == "not_applicable"
    assert not ScanRun.objects.get().jobs.filter(scanner__in=["osv", "codeql", "checkov"]).exists()


@pytest.mark.parametrize("kind", ["sbom", "registry-image"])
def test_reject_non_source_snapshot(owner, kind):
    snapshot = owner[3]
    snapshot.origin = {"kind": kind}
    snapshot.save(update_fields=["origin"])
    assert submit(owner).status_code == 400
    assert not ScanRun.objects.exists()


@pytest.mark.parametrize(
    "option",
    [
        {"selected_scanners": ["semgrep"]},
        {"excluded_paths": ["tests/*"]},
        {"semgrep_rules": ["other"]},
    ],
)
def test_cannot_combine_with_preliminary_options(owner, option):
    assert submit(owner, **option).status_code == 400
    assert not ScanRun.objects.exists()


def test_project_owner_other_organization_and_viewer_are_not_authorized(owner):
    project, actor, viewer, _, client = owner
    OrganizationMembership.objects.filter(user=actor).delete()
    Membership.objects.create(user=actor, project=project, role="owner")
    OrganizationMembership.objects.create(
        user=actor, organization=Organization.objects.create(name="Other"), role="owner"
    )
    assert not capabilities(owner)
    assert submit(owner).status_code == 403
    OrganizationMembership.objects.create(
        user=viewer, organization=project.organization, role="owner"
    )
    client.force_authenticate(viewer)
    assert not capabilities(owner)
    assert submit(owner).status_code == 403
    Membership.objects.filter(user=viewer).delete()
    assert submit(owner).status_code == 404
    assert not ScanRun.objects.exists()


def test_revocation_invalidates_replay_and_normal_launch_stays_available(owner):
    assert submit(owner).status_code == 201
    OrganizationMembership.objects.filter(user=owner[1]).delete()
    assert submit(owner).status_code == 403
    standard = submit(owner, key="standard", all_static=False)
    assert standard.status_code == 201
    assert "static_plan" not in standard.data


def test_no_fake_success_with_missing_or_stale_required_profile(owner, settings, tmp_path):
    set_inventory_profile(settings, tmp_path, "osv", age=73)
    assert submit(owner).status_code == 503
    set_inventory_profile(settings, tmp_path, "osv")
    settings.SCANNER_PROFILE = ""
    settings.TRIVY_PROJECT_IDS = set()
    assert submit(owner).status_code == 503
    assert not ScanRun.objects.exists() and not OutboxEvent.objects.exists()
