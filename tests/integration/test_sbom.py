import json
from pathlib import Path

import pytest
from core.execution import aggregate_run, lease
from core.models import SBOM, Artifact, SBOMComponent, ScannerJob
from django.db import transaction
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db


def parent_bom(run, state="succeeded", coverage="complete"):
    parent = ScannerJob.objects.create(run=run, scanner="syft", status=state, coverage=coverage)
    # Logic-test fixture only, not real scanner evidence.
    from core.models import JobAttempt
    from django.utils import timezone

    attempt = JobAttempt.objects.create(
        job=parent,
        runner_id="test",
        fencing_token=1,
        status="succeeded",
        lease_expires_at=timezone.now(),
        hard_deadline=timezone.now(),
    )
    artifact = Artifact.objects.create(
        attempt=attempt, object_key="reports/" + "a" * 32 + ".json", sha256="a" * 64, size=2
    )
    sbom = SBOM.objects.create(
        job=parent, artifact=artifact, spec_version="1.7", component_count=1, coverage=coverage
    )
    SBOMComponent.objects.create(
        sbom=sbom,
        ref="a",
        name="lodash",
        version="4.17.20",
        purl="pkg:npm/lodash@4.17.20",
        licenses=["MIT"],
    )
    child = ScannerJob.objects.create(run=run, scanner="grype", depends_on=parent, status="blocked")
    return parent, child, sbom


def test_dependent_job_waits_for_success_and_binds_exact_artifact(job):
    run, _, _, _ = job
    parent, child, sbom = parent_bom(run, state="running")
    assert lease("grype-worker", ["grype"]) is None
    with transaction.atomic():
        aggregate_run(type(run).objects.select_for_update().get(id=run.id))
    child.refresh_from_db()
    assert child.status == "blocked"
    parent.status = "succeeded"
    parent.save()
    with transaction.atomic():
        aggregate_run(type(run).objects.select_for_update().get(id=run.id))
    child.refresh_from_db()
    assert child.input_artifact_id == sbom.artifact_id
    leased = lease("grype-worker", ["grype"])
    assert leased["input_sha256"] == sbom.artifact.sha256
    assert leased["input_kind"] == "sbom"


def test_failed_missing_or_empty_upstream_does_not_become_success(job):
    run, _, _, _ = job
    parent, child, sbom = parent_bom(run, state="failed")
    with transaction.atomic():
        aggregate_run(type(run).objects.select_for_update().get(id=run.id))
    child.refresh_from_db()
    assert (child.status, child.diagnostic_code) == ("failed", "dependency_failed")
    assert child.attempts.count() == 0
    child.status = "blocked"
    child.save()
    parent.status = "succeeded"
    parent.save()
    sbom.component_count = 0
    sbom.save()
    with transaction.atomic():
        aggregate_run(type(run).objects.select_for_update().get(id=run.id))
    child.refresh_from_db()
    assert (child.status, child.coverage) == ("skipped", "unsupported")
    child.status = "blocked"
    child.save()
    sbom.components.all().delete()
    sbom.delete()
    with transaction.atomic():
        aggregate_run(type(run).objects.select_for_update().get(id=run.id))
    child.refresh_from_db()
    assert child.diagnostic_code == "dependency_artifact_missing"


def test_partial_run_explains_empty_inventory_without_revealing_source_paths(job):
    from core.models import ScanRun, SourceSnapshot

    # Only saved metadata is available. Reading this run must not open an archive.
    original, _, developer, viewer = job
    snapshot = SourceSnapshot.objects.create(
        project=original.project,
        uploaded_by=developer,
        manifest=[{"path": "private.pdf"}, {"path": "inventory.csv"}],
        archive_sha256="c" * 64,
        object_key="unavailable.zip",
    )
    run = ScanRun.objects.create(
        project=original.project,
        snapshot=snapshot,
        created_by=developer,
        idempotency_key="documents",
        request_sha256="d" * 64,
        status="running",
        profile={
            **original.profile,
            "ci_not_applicable": ["codeql", "osv", "codeql", "private-config-value"],
        },
    )
    parent, _, sbom = parent_bom(run, coverage="unsupported")
    sbom.components.all().delete()
    sbom.component_count = 0
    sbom.save()
    run.jobs.create(scanner="trivy", depends_on=parent, status="blocked")
    run.jobs.create(scanner="semgrep", status="succeeded", coverage="unsupported")
    run.jobs.create(scanner="gitleaks", status="succeeded", coverage="complete")
    with transaction.atomic():
        aggregate_run(ScanRun.objects.select_for_update().get(id=run.id))

    api = APIClient()
    api.force_authenticate(developer)
    url = f"/api/v1/scan-runs/{run.id}"
    assert "snapshot_file_count" not in api.get(f"/api/v1/scan-runs/{original.id}").data
    listing = api.get(f"/api/v1/projects/{run.project_id}/scan-runs")
    assert listing.status_code == 200
    assert b"snapshot_file_count" not in listing.content
    assert b"input_summary" not in listing.content
    detail = api.get(url)
    assert detail.status_code == 200
    assert (detail.data["status"], detail.data["coverage"]) == ("partial", "partial")
    assert detail.data["snapshot_file_count"] == 2
    assert detail.data["input_summary"]["documentation_only"] is False
    assert detail.data["not_applicable_scanners"] == ["codeql", "osv"]
    assert b"private-config-value" not in detail.content
    assert b"private.pdf" not in detail.content and b"inventory.csv" not in detail.content
    jobs = {j["scanner"]: j for j in api.get(url + "/jobs").data["results"]}
    assert len(jobs) == 5
    for scanner in ("grype", "trivy"):
        assert jobs[scanner]["diagnostic_code"] == "dependency_empty"
        assert jobs[scanner]["status"] == "skipped"
        assert jobs[scanner]["attempts"] == []
    api.force_authenticate(viewer)
    restricted = api.get(url)
    assert restricted.status_code == 200
    assert "snapshot_file_count" not in restricted.data
    assert "input_summary" not in restricted.data
    assert b"private.pdf" not in restricted.content
    api.force_authenticate(developer)
    snapshot.manifest = [{"path": "README.md"}]
    snapshot.save(update_fields=["manifest"])
    assert api.get(url).data["input_summary"] == {
        "file_count": 1, "readme_only": True, "documentation_only": True,
        "javascript_files": 0, "markup_files": 0,
    }
    run.status = "failed"
    run.save(update_fields=["status"])
    snapshot.manifest = [{"path": p} for p in ("private/app.JS", "index.html", "lib.ts", "private.md")]
    snapshot.save(update_fields=["manifest"])
    failed = api.get(url)
    assert b"private" not in failed.content
    assert failed.data["input_summary"] == {
        "file_count": 4, "readme_only": False, "documentation_only": False,
        "javascript_files": 2, "markup_files": 1,
    }
    api.force_authenticate(viewer)
    assert "input_summary" not in api.get(url).data
    api.force_authenticate(developer)
    snapshot.manifest = {}
    snapshot.save(update_fields=["manifest"])
    assert "snapshot_file_count" not in api.get(url).data
    other = type(run.project).objects.create(organization=run.project.organization, name="Other")
    snapshot.project = other
    snapshot.save(update_fields=["project"])
    assert api.get(url).status_code == 404


def test_sbom_components_are_scoped_and_raw_download_is_source_guarded(job):
    run, _, developer, viewer = job
    _, _, sbom = parent_bom(run)
    api = APIClient()
    api.force_authenticate(viewer)
    summary = api.get(f"/api/v1/scan-runs/{run.id}/sbom")
    assert summary.status_code == 200
    response = api.get(f"/api/v1/sboms/{sbom.id}/components?name=lodash")
    assert response.status_code == 200
    assert response.data["results"][0]["licenses"] == ["MIT"]
    from jsonschema import Draft202012Validator

    contract = json.loads(Path("packages/contracts/openapi.json").read_text())
    schema = {"$ref": "#/components/schemas/SBOMComponents", "components": contract["components"]}
    Draft202012Validator(schema).validate(json.loads(response.content))
    assert api.get(f"/api/v1/artifacts/{sbom.artifact_id}/download").status_code == 403
    assert api.get(f"/api/v1/sboms/{sbom.id}/components?cursor=bad").status_code == 400
    from django.contrib.auth import get_user_model

    outsider = get_user_model().objects.create_user(username="outsider")
    api.force_authenticate(outsider)
    assert api.get(f"/api/v1/sboms/{sbom.id}/components").status_code == 404
    assert api.get(f"/api/v1/scan-runs/{run.id}/sbom").status_code == 404


def test_dependency_cycle_is_rejected_without_execution(job):
    run, _, _, _ = job
    parent, child, _ = parent_bom(run, state="blocked")
    parent.depends_on = child
    parent.save()
    with transaction.atomic():
        aggregate_run(type(run).objects.select_for_update().get(id=run.id))
    parent.refresh_from_db()
    child.refresh_from_db()
    assert parent.diagnostic_code == child.diagnostic_code == "dependency_invalid"
    assert child.attempts.count() == 0


@pytest.mark.parametrize("scanner", ["grype", "trivy", "osv"])
def test_stale_pinned_job_fails_before_lease_without_substituting_a_profile(job, scanner):
    from datetime import timedelta

    from django.utils import timezone

    run, _, _, _ = job
    stale = (timezone.now() - timedelta(hours=73)).isoformat()
    pinned = {"database_built_at": stale, "database_sha256": "d" * 64}
    queued = ScannerJob.objects.create(run=run, scanner=scanner, profile=pinned)
    assert lease("test", [scanner]) is None
    queued.refresh_from_db()
    assert (queued.status, queued.coverage) == ("failed", "error")
    assert queued.diagnostic_code == "database_expired"
    assert queued.profile == pinned and not queued.attempts.exists()
    assert not queued.fencing_token
    run.refresh_from_db()
    assert run.status == "running"  # Existing Semgrep attempt is unaffected.


def test_osv_lease_uses_the_verification_date_instead_of_bundle_creation(job):
    from datetime import timedelta

    from django.utils import timezone

    run, _, _, _ = job
    pinned = {
        "database_built_at": (timezone.now() - timedelta(days=30)).isoformat(),
        "database_verified_at": timezone.now().isoformat(),
    }
    queued = ScannerJob.objects.create(run=run, scanner="osv", profile=pinned)
    assert lease("test", ["osv"])["job_id"] == str(queued.id)


def test_stale_database_cannot_create_a_successful_scan_profile(settings, tmp_path):
    import hashlib
    from datetime import datetime, timedelta, timezone

    from core.profile import ProfileUnavailable, inventory_profile

    rules = Path("scanners/adapters/grype/config.yaml").read_bytes()
    profile = {
        "image": "test/grype@sha256:" + "a" * 64,
        "scanner_version": "0.122.0",
        "platform": "linux/arm64",
        "license_reviewed": True,
        "rules_sha256": hashlib.sha256(rules).hexdigest(),
        "database_sha256": "b" * 64,
        "database_built_at": (datetime.now(timezone.utc) - timedelta(days=4)).isoformat(),
        "database_schema": "v6.1.10",
        "database_source": "https://grype.anchore.io/databases/pinned",
    }
    path = tmp_path / "profile.json"
    path.write_text(json.dumps(profile))
    settings.GRYPE_PROFILE = str(path)
    with pytest.raises(ProfileUnavailable, match="старше 72 часов"):
        inventory_profile("grype")
