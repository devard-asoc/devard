"""Owner-run Sonar scheduling uses the normal manual queue and its safety checks."""

import json
import uuid
from datetime import timedelta

import pytest
from core import sonar_execution
from core.models import AuditEvent, Membership, OrganizationMembership, Project, ScanRun
from core.tracker_models import SonarSubmission
from django.contrib.auth import get_user_model
from django.db import transaction
from django.utils import timezone
from rest_framework.exceptions import PermissionDenied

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
