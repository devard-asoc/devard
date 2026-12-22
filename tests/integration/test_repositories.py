import errno
import hashlib
import json
from datetime import timedelta
from pathlib import Path

import pytest
from core import execution
from core.gates import GITLAB_POLICY, evaluate
from core.gitlab import FetchError, binding
from core.models import Membership, RepositoryConnection, SourceImport
from django.contrib.auth import get_user_model
from django.utils import timezone
from jsonschema import Draft202012Validator, FormatChecker
from rest_framework.test import APIClient

from services.fetcher.__main__ import process_one
from tests.gitlab_fixture import gitlab_server as gitlab_server
from tests.integration.test_execution import job as job
from tests.unit.test_semgrep import report, result

pytestmark = pytest.mark.django_db(transaction=True)


def api(user):
    c = APIClient()
    c.force_authenticate(user)
    return c


@pytest.fixture
def source(job, gitlab_server, settings, tmp_path):
    run, _, user, viewer = job
    Membership.objects.create(project=run.project, user=user, role="maintainer")
    settings.GITLAB_LOCAL_HTTP = True
    path = tmp_path / "gitlab.json"
    config = {
        "instances": {"fixture": {"url": gitlab_server.url}},
        "credentials": {
            "scoped": {
                "platform_project_id": str(run.project_id),
                "instance_id": "fixture",
                "project_id": 7,
                "allowed_refs": ["main", "release/*"],
                "token": gitlab_server.token,
            }
        },
    }
    path.write_text(json.dumps(config))
    path.chmod(0o600)
    settings.GITLAB_CONFIG_PATH = path
    c = api(user)
    connected = c.post(
        f"/api/v1/projects/{run.project_id}/repository", {"secret_ref": "scoped"}, format="json"
    )
    assert connected.status_code == 200
    return run, user, viewer, c, gitlab_server, path


def submit(source, key="import-1", **changes):
    run, _, _, c, _, _ = source
    return c.post(
        f"/api/v1/projects/{run.project_id}/source-imports",
        {"ref": "main", **changes},
        format="json",
        HTTP_IDEMPOTENCY_KEY=key,
    )


def set_inventory_profile(settings, tmp_path, scanner, age=0):
    built = timezone.now() - timedelta(hours=age)
    config = Path(f"scanners/adapters/{scanner}/config.yaml")
    profile = {
        "image": f"test/{scanner}@sha256:" + "a" * 64,
        "platform": "linux/arm64",
        "rules_sha256": hashlib.sha256(config.read_bytes()).hexdigest(),
        "scanner_version": "1.0.0",
        "license_reviewed": True,
        "database_sha256": "b" * 64,
        "database_built_at": built.isoformat(),
        "database_schema": "2",
        "database_source": "ghcr.io/aquasecurity/trivy-db@sha256:" + "c" * 64,
    }
    path = tmp_path / f"{scanner}.json"
    path.write_text(json.dumps(profile))
    setattr(settings, scanner.upper() + "_PROFILE", str(path))
    return built


@pytest.mark.parametrize("scanner", ["grype", "trivy"])
def test_stale_profile_blocks_new_import_and_queued_fetch_but_not_replay(
    source, settings, tmp_path, monkeypatch, scanner
):
    run, _, _, client, _, _ = source
    queued = submit(source)
    assert queued.status_code == 202
    set_inventory_profile(settings, tmp_path, "syft")
    settings.TRIVY_PROJECT_IDS = {"*"} if scanner == "trivy" else set()
    settings.CODEQL_CI_PROJECTS = {"*"}
    built = set_inventory_profile(settings, tmp_path, scanner, 73)
    rejected = submit(source, key="second")
    assert rejected.status_code == 503 and scanner in str(rejected.data["detail"])
    assert submit(source).data["id"] == queued.data["id"]
    assert SourceImport.objects.count() == 1
    url = f"/api/v1/projects/{run.project_id}/scan-capabilities"
    result = client.get(url).data
    assert result["codeql_scope"] == "automatic"
    (item,) = [s for s in result["static_scanners"] if s["blocks_standard_run"]]
    assert item["scanner"] == scanner and item["ready"] is False
    assert item["unavailable_code"] == f"{scanner}_database_expired"
    assert item["database_expires_at"] == built + timedelta(hours=72)
    monkeypatch.setattr("services.fetcher.__main__.export", lambda *a, **kw: pytest.fail("export"))
    assert process_one()
    row = SourceImport.objects.get()
    assert row.diagnostic_code == item["unavailable_code"]
    assert not row.run_id and not row.commit_sha
    set_inventory_profile(settings, tmp_path, scanner, 50)
    info = client.get(url).data["static_scanners"]
    assert not any(s["blocks_standard_run"] for s in info)
    assert next(s for s in info if s["scanner"] == scanner)["database_expires_at"] > timezone.now()
    assert submit(source, key="after-refresh").status_code == 202


def test_conditional_profile_is_checked_only_for_applicable_manifests(source, settings, tmp_path):
    run, _, _, client, _, _ = source
    settings.SOURCE_CHECK_PROJECT_IDS = {"*"}
    settings.CODEQL_CI_PROJECTS = {"*"}
    set_inventory_profile(settings, tmp_path, "osv", 73)
    result = client.get(f"/api/v1/projects/{run.project_id}/scan-capabilities").data
    item = next(s for s in result["static_scanners"] if s["scanner"] == "osv")
    assert item["unavailable_code"] == "osv_database_expired"
    assert not item["blocks_standard_run"]
    assert submit(source).status_code == 202


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (OSError(errno.ENOSPC, "secret"), "import_storage_full"),
        (ValueError("secret"), "source_export_failed"),
    ],
)
def test_import_failure_records_safe_stage_only(source, monkeypatch, error, expected):
    def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr("services.fetcher.__main__.export", fail)
    assert submit(source).status_code == 202
    assert process_one()
    row = SourceImport.objects.get()
    assert row.status == "failed" and row.diagnostic_code == expected


def test_real_git_import_creates_snapshot_run_and_exact_sha_gate(source):
    first, user, viewer, c, server, _ = source
    response = submit(source)
    assert response.status_code == 202
    row = SourceImport.objects.get()
    assert row.status == "queued"
    assert process_one()
    row.refresh_from_db()
    assert row.status == "completed", row.diagnostic_code
    run = row.run
    assert run.snapshot.origin["commit_sha"] == server.first
    assert run.snapshot.origin["remote_project_id"] == 7
    assert run.snapshot.manifest and "hidden.txt" in [f["path"] for f in run.snapshot.manifest]
    assert server.token not in json.dumps(run.profile)
    leased = execution.lease("import-test-runner")
    assert leased["run_id"] == str(run.id)
    execution.store_report(leased["attempt_id"], report([result()]))
    execution.finalize(leased["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    observation = run.jobs.get(scanner="semgrep").attempts.get().observation_set.get()
    assert observation.provenance["commit_sha"] == server.first
    gate = evaluate(user, run.id)
    assert (
        gate.policy.document == GITLAB_POLICY
        and gate.inputs["source"]["commit_sha"] == server.first
    )
    assert (
        gate.status == "error"
    )  # Deterministic fixture config only has Semgrep, no fake four-scanner claim.
    detail = c.get("/api/v1/scan-runs/" + str(run.id))
    contract = json.loads(Path("packages/contracts/openapi.json").read_text())
    Draft202012Validator(
        {"$ref": "#/components/schemas/Run", "components": contract["components"]},
        format_checker=FormatChecker(),
    ).validate(json.loads(detail.content))
    assert api(viewer).get(f"/api/v1/projects/{first.project_id}/repository").data["bindings"] == []
    assert submit(source).data["id"] == row.id
    assert SourceImport.objects.count() == 1
    assert not process_one()


def test_import_idempotency_ref_scope_and_stale_expected_sha(source):
    response = submit(source, expected_sha="a" * 40)
    assert response.status_code == 202
    assert submit(source, expected_sha="b" * 40).status_code == 409
    assert submit(source, key="disallowed", ref="develop").status_code == 400
    assert process_one()
    row = SourceImport.objects.get()
    assert row.status == "failed" and row.diagnostic_code == "ref_moved" and row.run_id is None
    assert submit(source, key="new-attempt").status_code == 202


def test_import_retry_does_not_recheck_gitlab_or_duplicate_job(source):
    _, _, _, _, server, _ = source
    first = submit(source)
    assert first.status_code == 202
    server.branches = []
    server.empty_repo = True
    previous = len(server.requests)
    repeat = submit(source)
    assert repeat.status_code == 202 and repeat.json()["id"] == first.json()["id"]
    assert submit(source, key="invalid", ref="not-allowed").status_code == 400
    assert len(server.requests) == previous and SourceImport.objects.count() == 1


def test_revoked_membership_and_changed_connection_do_not_import(source):
    first, user, _, _, _, _ = source
    submit(source)
    RepositoryConnection.objects.filter(project=first.project).update(revision=2)
    process_one()
    assert SourceImport.objects.get().diagnostic_code == "connection_changed"
    submit(source, key="second")
    Membership.objects.filter(project=first.project, user=user).delete()
    process_one()
    assert not SourceImport.objects.exclude(run__isnull=True).exists()
    assert SourceImport.objects.get(idempotency_key="second").status == "failed"


def test_cancel_and_interrupted_import_do_not_create_run(source):
    first, user, viewer, c, _, _ = source
    response = submit(source)
    id = response.data["id"]
    assert (
        api(viewer).post(f"/api/v1/source-imports/{id}/cancel", {}, format="json").status_code
        == 403
    )
    assert (
        c.post(f"/api/v1/source-imports/{id}/cancel", {}, format="json").data["status"]
        == "cancelled"
    )
    assert not process_one()
    second = submit(source, key="expired").data["id"]
    SourceImport.objects.filter(id=second).update(
        status="fetching", deadline=timezone.now() - timedelta(seconds=1)
    )
    assert not process_one()
    row = SourceImport.objects.get(id=second)
    assert (
        row.status == "failed"
        and row.diagnostic_code == "import_interrupted"
        and row.run_id is None
    )


def test_binding_scope_config_permissions_and_role_matrix(source, settings):
    first, user, viewer, c, server, path = source
    outsider = get_user_model().objects.create_user(username="foreign", is_staff=True)
    endpoint = f"/api/v1/projects/{first.project_id}/repository"
    assert api(outsider).get(endpoint).status_code == 404
    assert api(viewer).post(endpoint, {"secret_ref": "scoped"}, format="json").status_code == 403
    Membership.objects.filter(project=first.project, user=user, role="maintainer").delete()
    assert c.post(endpoint, {"secret_ref": "scoped"}, format="json").status_code == 403
    data = json.loads(path.read_text())
    data["credentials"]["scoped"]["platform_project_id"] = "another-project"
    path.write_text(json.dumps(data))
    with pytest.raises(FetchError):
        binding(first.project_id, "scoped")
    data["credentials"]["scoped"]["platform_project_id"] = str(first.project_id)
    path.write_text(json.dumps(data))
    path.chmod(0o644)
    with pytest.raises(FetchError, match="configuration_invalid"):
        binding(first.project_id, "scoped")
    path.chmod(0o600)
    settings.GITLAB_LOCAL_HTTP = False
    with pytest.raises(FetchError):
        binding(first.project_id, "scoped")
    assert server.token not in str(api(viewer).get(endpoint).data)


def test_cancel_during_fetch_rejects_late_completion(source, monkeypatch):
    from services.fetcher import __main__ as worker

    submit(source)
    original = worker.export

    def cancelled(root, b, path, sha, check, **kwargs):
        SourceImport.objects.update(status="cancelled", diagnostic_code="cancelled_by_user")
        return original(root, b, path, sha, check)

    monkeypatch.setattr(worker, "export", cancelled)
    process_one()
    row = SourceImport.objects.get()
    assert row.status == "cancelled" and row.run_id is None


def test_reconnect_same_binding_is_idempotent_but_changed_revision_conflicts(source):
    first, _, _, c, _, _ = source
    submit(source)
    response = c.post(
        f"/api/v1/projects/{first.project_id}/repository", {"secret_ref": "scoped"}, format="json"
    )
    assert response.data["connection"]["revision"] == 1
    RepositoryConnection.objects.filter(project=first.project).update(revision=2)
    assert submit(source).status_code == 409


def test_gitlab_gate_rejects_missing_source_identity(source):
    from core.gates import capture, verdict

    first, _, _, _, _, _ = source
    first.refresh_from_db()
    inputs = capture(first, timezone.now())
    inputs["run_status"] = "completed"
    inputs["source"] = {"kind": "gitlab", "commit_sha": "a" * 40}
    _, reasons, _ = verdict(inputs, GITLAB_POLICY)
    assert any(r["code"] == "source_identity_missing" for r in reasons)


def test_account_revoked_during_fetch_cannot_create_run(source, monkeypatch):
    from services.fetcher import __main__ as worker

    _, user, _, _, _, _ = source
    submit(source)
    original = worker.export

    def revoke(root, b, path, sha, check, **kwargs):
        result = original(root, b, path, sha, check)
        get_user_model().objects.filter(id=user.id).update(is_active=False)
        return result

    monkeypatch.setattr(worker, "export", revoke)
    process_one()
    row = SourceImport.objects.get()
    assert row.status == "failed" and row.run_id is None
