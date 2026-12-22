"""Owner-run Sonar scheduling uses the normal manual queue and its safety checks."""

import json
import uuid
from datetime import timedelta

import pytest
from core import sonar, sonar_ci, sonar_execution
from core.models import (
    AuditEvent,
    Membership,
    OrganizationMembership,
    Project,
    ScanRun,
    SourceSnapshot,
)
from core.tracker_models import SonarSubmission
from django.contrib.auth import get_user_model
from django.db import transaction
from django.utils import timezone
from rest_framework.exceptions import PermissionDenied
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job
from tests.integration.test_sonar import setup as setup

pytestmark = pytest.mark.django_db


@pytest.fixture
def owner_run(setup):
    run, _, _, _, cfg = setup
    OrganizationMembership.objects.create(
        user=run.created_by, organization=run.project.organization, role="owner"
    )
    document = json.loads(cfg.read_text())
    document["projects"][str(run.project_id)]["submission"] = {
        "server_ref": "pinned",
        "image": "sonarsource/sonar-scanner-cli@sha256:" + "1" * 64,
    }
    cfg.write_text(json.dumps(document))
    return run, cfg


def schedule(run):
    with transaction.atomic():
        Project.objects.select_for_update().get(pk=run.project_id)
        return sonar_execution.schedule_for_owner(run)


def test_owner_schedules_one_audited_manual_submission_bound_to_exact_snapshot(owner_run):
    run, cfg = owner_run
    assert schedule(run) == "scheduled"
    assert schedule(run) == "scheduled"
    job = SonarSubmission.objects.get(run=run)
    assert job.status == "queued"
    assert job.requested_by == run.created_by
    assert job.ci_evidence is None
    opts = sonar_execution.bound_options(job)
    assert opts["commit_sha"] == run.snapshot.origin["commit_sha"]
    assert opts["archive_sha256"] == run.snapshot.archive_sha256
    assert opts["project_id"] == str(run.project_id)
    sonar_execution.finish(job, "submitted")
    cfg.unlink()
    assert schedule(run) == "scheduled"
    assert SonarSubmission.objects.get(run=run).pk == job.pk
    audit = AuditEvent.objects.get(project=run.project, action="sonar.requested")
    assert audit.resource_id == job.pk and audit.actor == run.created_by


@pytest.mark.parametrize(
    "case,expected",
    [
        ("zip", "gitlab_required"),
        ("missing", "not_configured"),
        ("summary_only", "not_configured"),
        ("empty_submission", "not_configured"),
        ("insecure", "not_configured"),
        ("no_sources", "not_applicable"),
        ("other_ref", "ref_mismatch"),
        ("other_repository", "ref_mismatch"),
        ("invalid_sha", "ref_mismatch"),
        ("unpinned", "ref_mismatch"),
        ("invalid_server", "ref_mismatch"),
        ("invalid_dotnet", "ref_mismatch"),
        ("numeric_sha", "ref_mismatch"),
    ],
)
def test_owner_skips_inapplicable_or_unbound_inputs_without_queueing(owner_run, case, expected):
    run, cfg = owner_run
    if case == "zip":
        run.snapshot.origin = {}
    elif case == "missing":
        cfg.unlink()
    elif case in {
        "summary_only",
        "empty_submission",
        "unpinned",
        "invalid_server",
        "invalid_dotnet",
    }:
        document = json.loads(cfg.read_text())
        binding = document["projects"][str(run.project_id)]
        if case == "summary_only":
            del binding["submission"]
        elif case == "empty_submission":
            binding["submission"] = {}
        elif case == "invalid_server":
            binding["submission"]["server_ref"] = None
        elif case == "invalid_dotnet":
            run.snapshot.manifest = [{"path": "App.csproj", "bytes": 5}]
            binding["submission"]["dotnet_image"] = 1
        else:
            binding["submission"]["image"] = "sonarsource/sonar-scanner-cli:latest"
        cfg.write_text(json.dumps(document))
    elif case == "insecure":
        cfg.chmod(0o644)
    elif case == "no_sources":
        run.snapshot.manifest = [{"path": "README.md", "bytes": 100}]
    elif case == "other_ref":
        run.snapshot.origin["ref"] = "other"
    elif case == "other_repository":
        run.snapshot.origin["remote_project_id"] = 948
    elif case == "invalid_sha":
        run.snapshot.origin["commit_sha"] = "main"
    elif case == "numeric_sha":
        run.snapshot.origin["commit_sha"] = 10**39
    run.snapshot.save(update_fields=["origin", "manifest"])
    assert schedule(run) == expected
    assert not SonarSubmission.objects.exists()
    assert not AuditEvent.objects.filter(action="sonar.requested").exists()


@pytest.mark.parametrize("case", ["inactive", "member", "viewer", "admin_without_owner"])
def test_owner_rechecks_account_and_project_rights(owner_run, case):
    run, _ = owner_run
    actor = run.created_by
    if case == "inactive":
        get_user_model().objects.filter(pk=actor.pk).update(is_active=False)
    elif case == "viewer":
        Membership.objects.filter(user=actor, project=run.project).update(role="viewer")
    else:
        OrganizationMembership.objects.filter(user=actor).update(role="member")
        if case == "admin_without_owner":
            get_user_model().objects.filter(pk=actor.pk).update(is_superuser=True)
    with pytest.raises(PermissionDenied):
        schedule(run)
    assert not SonarSubmission.objects.exists()


@pytest.mark.parametrize("state,expired", [("queued", "expired"), ("running", "interrupted")])
def test_owner_respects_active_jobs_across_runs_and_reaps_expired_submissions(
    owner_run, state, expired
):
    run, _ = owner_run
    other = ScanRun.objects.create(
        project=run.project,
        snapshot=run.snapshot,
        created_by=run.created_by,
        idempotency_key="prior",
        request_sha256="a" * 64,
        profile={},
    )
    previous = SonarSubmission.objects.create(
        run=other,
        requested_by=run.created_by,
        request_key=uuid.uuid4(),
        binding_hash="a" * 64,
        status=state,
        deadline=timezone.now() + timedelta(minutes=1),
    )
    assert schedule(run) == "busy"
    assert SonarSubmission.objects.count() == 1
    SonarSubmission.objects.filter(pk=previous.pk).update(
        created_at=timezone.now() - timedelta(hours=2),
        deadline=timezone.now() - timedelta(seconds=1),
    )
    assert schedule(run) == "scheduled"
    previous.refresh_from_db()
    assert previous.status == expired
    assert SonarSubmission.objects.filter(run=run, status="queued").count() == 1


def test_owner_submission_and_audit_rollback_with_the_scan(owner_run):
    run, _ = owner_run
    with transaction.atomic():
        assert schedule(run) == "scheduled"
        transaction.set_rollback(True)
    assert not SonarSubmission.objects.exists()
    assert not AuditEvent.objects.filter(action="sonar.requested").exists()


def branch_run(parent, ref="feature/demo"):
    snapshot = SourceSnapshot.objects.create(
        project=parent.project,
        uploaded_by=parent.created_by,
        origin={**parent.snapshot.origin, "ref": ref, "commit_sha": "b" * 40},
        object_key=parent.snapshot.object_key,
        manifest=parent.snapshot.manifest,
        archive_sha256=parent.snapshot.archive_sha256,
    )
    return ScanRun.objects.create(
        project=parent.project,
        snapshot=snapshot,
        created_by=parent.created_by,
        idempotency_key=str(uuid.uuid4()),
        request_sha256="a" * 64,
        profile={},
    )


def set_destinations(run, cfg, mapping):
    document = json.loads(cfg.read_text())
    document["projects"][str(run.project_id)]["ci_ref_projects"] = mapping
    cfg.write_text(json.dumps(document))


@pytest.mark.parametrize(
    "mapping",
    [
        {"refs/tags/feature/demo": "isolated"},
        {"feature/demo": "isolated"},
        {"refs/heads/feature/demo": "demo"},
        {"refs/heads/feature/demo": "isolated", "refs/heads/other": "isolated"},
        {"refs/heads/feature/demo": "invalid key"},
        ["refs/heads/feature/demo"],
    ],
)
def test_owner_requires_unique_exact_branch_destination(owner_run, mapping):
    main, cfg = owner_run
    run = branch_run(main)
    set_destinations(main, cfg, mapping)
    assert schedule(run) == "ref_mismatch"
    assert not SonarSubmission.objects.exists()


@pytest.mark.parametrize("case", ["invalid_primary", "merge_request", "invalid_ref", "tag"])
def test_owner_branch_rejects_ambiguous_source_or_destination(owner_run, case):
    main, cfg = owner_run
    ref = "feature/../demo" if case == "invalid_ref" else "feature/demo"
    feature = branch_run(main, ref)
    set_destinations(main, cfg, {"refs/heads/" + ref: "isolated"})
    if case == "invalid_primary":
        document = json.loads(cfg.read_text())
        document["projects"][str(main.project_id)]["project_key"] = ["demo"]
        cfg.write_text(json.dumps(document))
    elif case == "merge_request":
        feature.snapshot.origin["merge_request"] = {"iid": 1}
        feature.snapshot.save(update_fields=["origin"])
    elif case == "tag":
        feature.snapshot.origin["ref_type"] = "tag"
        feature.snapshot.save(update_fields=["origin"])
    assert schedule(feature) == "ref_mismatch"
    assert not SonarSubmission.objects.exists()


def test_owner_can_queue_primary_after_alternate_but_not_while_ci_is_active(owner_run):
    main, cfg = owner_run
    feature = branch_run(main)
    set_destinations(main, cfg, {"refs/heads/feature/demo": "isolated"})
    sonar_ci.schedule(feature)
    ci = SonarSubmission.objects.get(run=feature)
    assert ci.status == "queued" and ci.ci_evidence["state"] == "pending"
    assert schedule(main) == "busy"
    sonar_execution.finish(ci, "submitted")
    assert schedule(branch_run(main)) == "scheduled"
    assert schedule(main) == "scheduled"


def test_owner_branch_queue_preserves_serial_leases_and_manual_admission(owner_run):
    main, cfg = owner_run
    feature = branch_run(main)
    set_destinations(main, cfg, {"refs/heads/feature/demo": "isolated"})
    Membership.objects.create(project=main.project, user=main.created_by, role="maintainer")
    user = APIClient()
    user.force_authenticate(main.created_by)
    registration = user.post(
        f"/api/v1/projects/{main.project_id}/runners",
        {"name": "sonar", "scanners": ["sonar"]},
        format="json",
    )
    assert registration.status_code == 201
    runner = APIClient()
    runner.credentials(HTTP_AUTHORIZATION="Bearer " + registration.data["token"])
    base = "/api/v1/internal/sonar/"

    def lease():
        return runner.post(base + "lease", {}, format="json")

    assert schedule(main) == "scheduled"
    assert schedule(feature) == "scheduled"
    assert schedule(feature) == "scheduled"
    assert schedule(branch_run(main)) == "busy"
    assert SonarSubmission.objects.filter(status="queued", ci_evidence__isnull=True).count() == 2
    first = lease().json()
    assert first["project_key"] == "demo" and first["commit_sha"] == "a" * 40
    assert lease().status_code == 204
    assert (
        runner.post(
            base + first["id"] + "/complete",
            {"status": "submitted", "ce_task_id": "main-receipt"},
            format="json",
            HTTP_X_SONAR_LEASE=first["lease"],
        ).status_code
        == 200
    )
    # Manual admission still excludes other pending requests in the same project.
    assert (
        user.post(
            f"/api/v1/scan-runs/{main.id}/sonar/submissions",
            {},
            format="json",
            HTTP_IDEMPOTENCY_KEY=str(uuid.uuid4()),
        ).status_code
        == 409
    )
    second = lease().json()
    assert second["project_key"] == "isolated" and second["commit_sha"] == "b" * 40
    assert second["id"] == str(SonarSubmission.objects.get(run=feature).id)
    set_destinations(main, cfg, {"refs/heads/feature/demo": "demo"})
    assert runner.get(
        base + second["id"] + "/state", HTTP_X_SONAR_LEASE=second["lease"]
    ).status_code in (401, 403)


def test_branch_summary_uses_only_recorded_owner_mapping_and_exact_revision(owner_run, monkeypatch):
    main, cfg = owner_run
    feature = branch_run(main)
    set_destinations(main, cfg, {"refs/heads/feature/demo": "isolated"})
    client = APIClient()
    client.force_authenticate(main.created_by)
    url = f"/api/v1/scan-runs/{feature.id}/sonar"
    queries = []

    def read(config, path, params, **kwargs):
        assert config["project_key"] == "isolated"
        queries.append(params)
        if path.endswith("/search"):
            return {
                "analyses": [
                    {"key": "wrong", "revision": "a" * 40, "date": "2026-01-01T12:00:00Z"},
                    {"key": "exact", "revision": "b" * 40, "date": "2026-01-01T11:00:00Z"},
                ]
            }
        return {"projectStatus": {"status": "OK"}}

    monkeypatch.setattr(sonar, "read_json", read)
    # An ordinary manual run cannot use a CI-only project binding.
    assert client.get(url).data == {"state": "outside_binding"}
    assert (
        client.post(
            url + "/submissions", {}, format="json", HTTP_IDEMPOTENCY_KEY=str(uuid.uuid4())
        ).status_code
        == 409
    )
    assert not queries
    assert schedule(feature) == "scheduled"
    assert client.get(url).data["analysis_id"] == "exact"
    assert queries == [{"project": "isolated", "ps": 100, "p": 1}, {"analysisId": "exact"}]
    queries.clear()
    set_destinations(main, cfg, {"refs/heads/feature/demo": "moved"})
    assert client.get(url).data["state"] == "unconfigured"
    assert not queries
    assert sonar_execution.bound_options(SonarSubmission.objects.get(run=feature)) is None


def test_owner_branch_revalidates_authority_before_lease(owner_run):
    main, cfg = owner_run
    feature = branch_run(main)
    set_destinations(main, cfg, {"refs/heads/feature/demo": "isolated"})
    assert schedule(feature) == "scheduled"
    submission = SonarSubmission.objects.get(run=feature)
    assert sonar_execution.bound_options(submission)["project_key"] == "isolated"
    OrganizationMembership.objects.filter(user=main.created_by).delete()
    assert sonar_execution.bound_options(submission) is None
