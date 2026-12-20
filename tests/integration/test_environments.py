import copy
import json
from datetime import timedelta

import pytest
from core import ci_environment, dast
from core.environment_models import Environment, EnvironmentOperation
from core.models import AuditEvent, OrganizationMembership
from core.runner_identities import digest
from core.runner_models import RunnerIdentity
from django.utils import timezone
from rest_framework.exceptions import ValidationError
from rest_framework.test import APIClient

from tests.integration.test_dast import client
from tests.integration.test_dast import target as target
from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def setup(target, settings):
    run, user, approver, owner, prefix, tid = target
    OrganizationMembership.objects.create(
        user=user, organization=run.project.organization, role="owner"
    )
    cfg = json.loads(settings.DAST_CONFIG_PATH.read_text())
    cfg["networks"]["fixture"]["scanners"]["zap"] = cfg["networks"]["fixture"]["scanners"]["nuclei"]
    settings.DAST_CONFIG_PATH.write_text(json.dumps(cfg))
    raw = "asoc_runner_" + "e" * 43
    runner = RunnerIdentity.objects.create(
        project=run.project,
        created_by=user,
        admission="approved", admitted_by=approver,
        name="selected worker",
        scanners=["zap", "nuclei"],
        token_sha256=digest(raw),
    )
    worker = APIClient()
    worker.credentials(HTTP_AUTHORIZATION="Bearer " + raw)
    ep = f"/api/v1/projects/{run.project_id}/environments"
    data = {
        "name": "Local reviewed template",
        "mode": "local_docker",
        "reason": "Reviewed pinned application and scanners",
        "configuration": {
            "runtime_image": "sha256:" + "b" * 64,
            "allowed_images": ["sha256:" + "a" * 64],
            "allowed_cidrs": [],
            "auth_binding_ref": "fixture",
            "scanners": {"zap": cfg["networks"]["fixture"]["scanners"]["zap"]},
            "allowed_modes": ["baseline", "healthcheck", "workflow"],
        },
    }
    result = owner.post(ep + "/templates", data, format="json")
    assert result.status_code == 201, result.data
    payload = {
        "name": "Staging",
        "origin": "http://appsec-target:8080",
        "runner_id": str(runner.id),
        "template_id": result.data["id"],
        "application": {"image": "sha256:" + "a" * 64, "port": 8080},
        "allowed_modes": ["baseline", "healthcheck"],
        "openapi": {"openapi": "3.1.0", "paths": {"/": {"get": {}}}},
    }
    created = owner.post(ep, payload, format="json")
    assert created.status_code == 201, created.data
    return {
        "run": run,
        "user": user,
        "approver": approver,
        "owner": owner,
        "worker": worker,
        "runner": runner,
        "ep": ep,
        "id": created.data["id"],
        "payload": payload,
        "template": data,
    }


def check_body(setup, failed=False):
    suffix = setup["id"].replace("-", "")
    return {
        "status": "failed" if failed else "completed",
        "checks": [
            {"kind": "network", "status": "passed", "code": "network_ready"},
            {"kind": "dns", "status": "passed", "code": "dns_ready"},
            {
                "kind": "application",
                "status": "failed" if failed else "passed",
                "code": "application_unreachable" if failed else "application_ready",
            },
            {"kind": "tls", "status": "skipped", "code": "tls_not_applicable"},
            {"kind": "auth", "status": "skipped", "code": "auth_not_required"},
            {"kind": "scanners", "status": "passed", "code": "scanners_ready"},
        ],
        "binding": {
            "network": "appsec-dast-env-" + suffix,
            "target_container": "appsec-env-" + suffix,
            "connection": {"mode": "local_docker"},
        },
    }


def queue_and_lease(s):
    result = s["owner"].post(
        s["ep"] + "/" + s["id"] + "/operations", {"kind": "provision"}, format="json"
    )
    assert result.status_code == 201, result.data
    leased = s["worker"].post(
        "/api/v1/internal/environments/lease",
        {"capabilities": ["env_onboarding_v1", "environment_gateway_v1"]},
        format="json",
    )
    assert leased.status_code == 200, leased.data
    callback = APIClient()
    callback.credentials(HTTP_AUTHORIZATION="Bearer " + leased.data["capability"])
    return (
        callback,
        "/api/v1/internal/environments/operations/" + leased.data["operation_id"],
        leased.data,
    )


def verify(s):
    callback, url, leased = queue_and_lease(s)
    result = callback.post(url + "/complete", check_body(s), format="json")
    assert result.status_code == 200, result.data
    return callback, url, leased


def approve(s):
    verify(s)
    result = s["owner"].post(s["ep"] + "/" + s["id"] + "/submit", {"revision": 1}, format="json")
    assert result.status_code == 200, result.data
    result = client(s["approver"]).post(
        s["ep"] + "/" + s["id"] + "/approve",
        {"revision": 1, "reason": "Independent reviewed scope"},
        format="json",
    )
    assert result.status_code == 200, result.data
    return result


def test_full_lifecycle_and_selected_runner_for_scan(setup):
    s = setup
    env = Environment.objects.get(target_id=s["id"])
    assert not dast.ready(env.target)
    result = approve(s)
    assert result.data["state"] == "ready" and result.data["target_id"] == s["id"]
    env.refresh_from_db()
    env.target.refresh_from_db()
    assert dast.ready(env.target)
    row = s["owner"].get(f"/api/v1/projects/{s['run'].project_id}/dast/targets").data["results"][-1]
    assert row["environment_id"] == s["id"] and row["environment_state"] == "ready"
    queued = s["owner"].post(
        f"/api/v1/projects/{s['run'].project_id}/dast/runs",
        {"target_id": s["id"], "scanner": "zap", "mode": "baseline"},
        format="json",
        HTTP_IDEMPOTENCY_KEY="environment-baseline",
    )
    assert queued.status_code == 201, queued.data
    other_token = "asoc_runner_" + "o" * 43
    RunnerIdentity.objects.create(
        project=s["run"].project,
        created_by=s["user"],
        admission="approved", admitted_by=s["approver"],
        name="other worker",
        scanners=["zap"],
        token_sha256=digest(other_token),
    )
    other = APIClient()
    other.credentials(HTTP_AUTHORIZATION="Bearer " + other_token)
    caps = {"scanners": ["zap"], "capabilities": ["environment_gateway_v1"]}
    assert other.post("/api/v1/internal/dast/lease", caps, format="json").status_code == 204
    assert (
        s["worker"]
        .post("/api/v1/internal/dast/lease", {"scanners": ["zap"]}, format="json")
        .status_code
        == 204
    )
    result = s["worker"].post("/api/v1/internal/dast/lease", caps, format="json")
    assert result.status_code == 200, result.data
    assert (
        result.data["connection"] == {"mode": "local_docker"}
        and result.data["environment_revision"] == 1
    )
    assert result.data["application_image"] == "sha256:" + "a" * 64
    assert (
        s["owner"]
        .post(s["ep"] + "/" + s["id"] + "/operations", {"kind": "check"}, format="json")
        .status_code
        == 409
    )


def test_failed_checks_and_fabricated_route_do_not_make_environment_verified(setup):
    callback, url, _ = queue_and_lease(setup)
    body = check_body(setup)
    body["binding"]["target_container"] = "unrelated-container"
    assert callback.post(url + "/complete", body, format="json").status_code == 400
    body = check_body(setup)
    body["checks"][1]["address"] = "secret-value"
    assert callback.post(url + "/complete", body, format="json").status_code == 400
    body = check_body(setup, failed=True)
    assert callback.post(url + "/complete", body, format="json").status_code == 200
    detail = setup["owner"].get(setup["ep"] + "/" + setup["id"]).data
    assert detail["state"] == "draft" and detail["verified_revision"] is None
    assert (
        setup["owner"]
        .post(setup["ep"] + "/" + setup["id"] + "/submit", {"revision": 1}, format="json")
        .status_code
        == 400
    )


def test_local_self_approval_requires_explicit_org_admin_setting_and_audit(setup):
    s = setup
    verify(s)
    assert (
        s["owner"]
        .post(s["ep"] + "/" + s["id"] + "/submit", {"revision": 1}, format="json")
        .status_code
        == 200
    )
    request = {"revision": 1, "reason": "Local prototype review"}
    assert (
        s["owner"].post(s["ep"] + "/" + s["id"] + "/approve", request, format="json").status_code
        == 403
    )
    assert (
        client(s["approver"])
        .put(
            s["ep"] + "/settings",
            {"simplified_local_approval": True, "reason": "Not an administrator"},
            format="json",
        )
        .status_code
        == 403
    )
    result = s["owner"].put(
        s["ep"] + "/settings",
        {"simplified_local_approval": True, "reason": "Explicit local prototype policy"},
        format="json",
    )
    assert result.status_code == 200 and not s["user"].is_superuser
    assert (
        s["owner"].post(s["ep"] + "/" + s["id"] + "/approve", request, format="json").status_code
        == 200
    )
    assert AuditEvent.objects.filter(action="environment.local_self_approved").exists()
    env = Environment.objects.get(target_id=s["id"])
    assert dast.ready(env.target)
    s["owner"].put(
        s["ep"] + "/settings",
        {"simplified_local_approval": False, "reason": "Restore independent approval"},
        format="json",
    )
    assert not dast.ready(env.target)
    assert s["owner"].get(s["ep"] + "/" + s["id"]).data["state"] == "pending"
    targets = s["owner"].get(f"/api/v1/projects/{s['run'].project_id}/dast/targets").data["results"]
    row = next(t for t in targets if str(t["id"]) == s["id"])
    assert row["environment_state"] == "pending" and not row["approved"]
    reviewed = client(s["approver"]).post(
        s["ep"] + "/" + s["id"] + "/approve",
        {"revision": 1, "reason": "Independent approval after prototype policy disabled"},
        format="json",
    )
    assert reviewed.status_code == 200, reviewed.data
    assert reviewed.data["state"] == "ready"


def test_edit_and_workflow_change_invalidate_revision_and_approval(setup):
    s = setup
    approve(s)
    endpoint = s["ep"] + "/" + s["id"]
    result = s["owner"].put(
        endpoint,
        {"revision": 1, "reason": "Change configured request rate", "max_rps": 3},
        format="json",
    )
    assert result.status_code == 200, result.data
    assert (
        result.data["revision"] == 2
        and result.data["state"] == "draft"
        and result.data["approved_by"] is None
    )
    assert (
        s["owner"]
        .put(endpoint, {"revision": 1, "reason": "Stale update", "max_rps": 4}, format="json")
        .status_code
        == 409
    )
    verify(s)
    workflow = f"/api/v1/projects/{s['run'].project_id}/dast/targets/{s['id']}/workflow"
    assert s["owner"].get(workflow).status_code == 200
    changed = s["owner"].put(
        workflow,
        {
            "revision": 2,
            "reason": "Change approved API scope",
            "openapi": {"openapi": "3.1.0", "paths": {"/other": {"get": {}}}},
        },
        format="json",
    )
    assert changed.status_code == 200, changed.data
    env = Environment.objects.get(target_id=s["id"])
    assert env.state == "draft" and env.verified_revision is None and env.target.revision == 3


def test_cancel_rotate_and_secret_changes_fence_worker_callbacks(setup, settings):
    s = setup
    callback, url, leased = queue_and_lease(s)
    assert callback.get(url + "/state").data["status"] == "running"
    result = s["owner"].post(
        s["ep"] + "/" + s["id"] + "/operations/" + leased["operation_id"] + "/cancel",
        {},
        format="json",
    )
    assert result.status_code == 200
    assert callback.get(url + "/state").status_code == 403
    assert callback.post(url + "/complete", check_body(s), format="json").status_code == 409
    callback, url, _ = queue_and_lease(s)
    s["runner"].revision += 1
    s["runner"].save(update_fields=["revision"])
    assert callback.post(url + "/complete", check_body(s), format="json").status_code == 403
    op = EnvironmentOperation.objects.get(pk=url.split("/")[-1])
    op.deadline = timezone.now() - timedelta(seconds=1)
    op.save()
    assert s["owner"].get(s["ep"] + "/" + s["id"]).data["operations"][0]["status"] == "timed_out"
    verify(s)
    cfg = json.loads(settings.DAST_CONFIG_PATH.read_text())
    cfg["networks"]["fixture"]["auth"]["bearer"]["value"] = "rotated-private-value"
    settings.DAST_CONFIG_PATH.write_text(json.dumps(cfg))
    assert s["owner"].get(s["ep"] + "/" + s["id"]).data["state"] == "draft"


def test_catalog_permissions_and_no_credentials_in_public_documents(setup):
    s = setup
    catalog = s["owner"].get(s["ep"] + "/catalog")
    assert catalog.status_code == 200 and catalog.data["can_manage_catalog"]
    assert "synthetic-auth-token" not in json.dumps(catalog.data, default=str)
    readonly = client(s["approver"]).get(s["ep"] + "/catalog")
    assert not readonly.data["can_manage"] and not readonly.data["operator_bindings"]
    assert client(s["approver"]).post(s["ep"], s["payload"], format="json").status_code == 403
    assert (
        client(s["approver"]).post(s["ep"] + "/templates", s["template"], format="json").status_code
        == 403
    )
    assert "synthetic-auth-token" not in json.dumps(s["owner"].get(s["ep"]).data, default=str)


@pytest.mark.parametrize(
    "change",
    [
        {"runner_id": "not-a-uuid"},
        {"origin": "http://user:secret@host"},
        {"origin": "https://host/path"},
        {"application": {"image": "image:latest", "port": 8080}},
        {"ci_enabled": True},
        {"auth_ref": "arbitrary"},
    ],
)
def test_invalid_environment_configuration_is_rejected(setup, change):
    result = setup["owner"].post(setup["ep"], {**setup["payload"], **change}, format="json")
    assert result.status_code == 400, result.data


def test_existing_gateway_scope_and_success_contract(setup):
    s = setup
    template = copy.deepcopy(s["template"])
    template["mode"] = "existing"
    template["configuration"]["allowed_cidrs"] = ["0.0.0.0/0"]
    assert s["owner"].post(s["ep"] + "/templates", template, format="json").status_code == 400
    template["configuration"]["allowed_cidrs"] = ["10.42.0.0/16"]
    template["configuration"]["allowed_images"] = []
    result = s["owner"].post(s["ep"] + "/templates", template, format="json")
    assert result.status_code == 201, result.data
    payload = {
        **s["payload"],
        "template_id": result.data["id"],
        "origin": "http://staging.corp.internal:8080",
        "application": {},
    }
    result = s["owner"].post(s["ep"], payload, format="json")
    assert result.status_code == 201, result.data
    s = {**s, "id": result.data["id"]}
    assert (
        s["owner"]
        .post(s["ep"] + "/" + s["id"] + "/operations", {"kind": "check"}, format="json")
        .status_code
        == 403
    )
    assert (
        client(s["approver"])
        .post(
            s["ep"] + "/" + s["id"] + "/approve",
            {"revision": 1, "reason": "Authorized destination before network access"},
            format="json",
        )
        .status_code
        == 200
    )
    callback, url, lease = queue_and_lease(s)
    assert lease["template"]["mode"] == "existing"
    body = check_body(s)
    suffix = s["id"].replace("-", "")
    body["binding"]["connection"] = {
        "mode": "existing",
        "gateway_host": "appsec-target",
        "gateway_port": 8080,
        "allowed_cidrs": ["10.42.0.0/16"],
    }
    body["binding"]["gateway_egress_network"] = "appsec-env-egress-" + suffix
    assert callback.post(url + "/complete", body, format="json").status_code == 200
    assert s["owner"].get(s["ep"] + "/" + s["id"]).data["state"] == "ready"


def test_postman_yaml_and_ci_plan_do_not_invent_deployment_proof(setup):
    s = setup
    data = {k: v for k, v in s["payload"].items() if k != "openapi"}
    data["openapi_yaml"] = "openapi: 3.1.0\npaths:\n  /health:\n    get: {}\n"
    response = s["owner"].post(s["ep"], data, format="json")
    assert response.status_code == 201, response.data
    assert "/health" in response.data["openapi"]["paths"]
    env = Environment.objects.get(target_id=s["id"])
    env.configuration.update(ci_enabled=True)
    env.save()
    assert any(row["target"] == s["id"] for row in ci_environment.configured_plan(s["run"]))
    with pytest.raises((ValueError, ValidationError)):
        ci_environment.target_for(s["run"], {"target": s["id"], "revision": 1})


def test_missing_oidc_session_finishes_operation_without_starving_worker(setup, settings):
    s = setup
    cfg = json.loads(settings.DAST_CONFIG_PATH.read_text())
    cfg["networks"]["fixture"]["auth"]["oidc-expired"] = {
        "type": "oidc",
        "issuer": "https://idp.example.test",
        "client_id": "asoc-test",
        "verify_path": "/private",
        "identity_field": "user",
        "expected": "fixture",
    }
    settings.DAST_CONFIG_PATH.write_text(json.dumps(cfg))
    payload = {
        **s["payload"],
        "origin": "https://appsec-target:8443",
        "application": {"image": "sha256:" + "a" * 64, "port": 8443},
        "auth_ref": "oidc-expired",
    }
    created = s["owner"].post(s["ep"], payload, format="json")
    assert created.status_code == 201, created.data
    endpoint = s["ep"] + "/" + created.data["id"]
    assert (
        s["owner"].post(endpoint + "/operations", {"kind": "provision"}, format="json").status_code
        == 201
    )
    result = s["worker"].post(
        "/api/v1/internal/environments/lease",
        {"capabilities": ["env_onboarding_v1"]},
        format="json",
    )
    assert result.status_code == 204
    detail = s["owner"].get(endpoint).data
    assert detail["operations"][0]["status"] == "failed"
    assert len(detail["operations"][0]["checks"]) == 6
    assert next(c for c in detail["checks"] if c["kind"] == "auth") == {
        "kind": "auth",
        "status": "failed",
        "code": "auth_failed",
    }
    # Next queued environment can still be leased by the same worker.
    _, _, leased = queue_and_lease(s)
    assert leased["target_id"] == s["id"]


@pytest.mark.parametrize(
    "template_change", [{"mode": []}, {"configuration": {"allowed_modes": [{}]}}]
)
def test_malformed_template_values_return_validation_errors(setup, template_change):
    data = copy.deepcopy(setup["template"])
    for key, value in template_change.items():
        if key == "configuration":
            data[key].update(value)
        else:
            data[key] = value
    assert setup["owner"].post(setup["ep"] + "/templates", data, format="json").status_code == 400


def test_cancel_committing_while_callback_waits_on_project_lock_is_respected(setup, monkeypatch):
    """Exercise the pre-lock-read race with a real second database connection."""
    import threading

    from core.models import Project
    from django.db import close_old_connections, transaction
    from django.db.models.query import QuerySet

    s = setup
    callback, url, leased = queue_and_lease(s)
    initial_read = threading.Event()
    result = {}
    original_get = QuerySet.get

    def observed_get(queryset, *args, **kwargs):
        row = original_get(queryset, *args, **kwargs)
        if (
            queryset.model is EnvironmentOperation
            and not queryset.query.select_for_update
            and threading.current_thread().name == "environment-callback-race"
        ):
            initial_read.set()
        return row

    monkeypatch.setattr(QuerySet, "get", observed_get)

    def finish():
        close_old_connections()
        try:
            result["response"] = callback.post(url + "/complete", check_body(s), format="json")
        except Exception as error:
            result["error"] = error
        finally:
            close_old_connections()

    worker = threading.Thread(target=finish, name="environment-callback-race")
    with transaction.atomic():
        Project.objects.select_for_update(no_key=True).get(pk=s["run"].project_id)
        worker.start()
        assert initial_read.wait(5), "Callback did not read the operation"
        cancelled = s["owner"].post(
            s["ep"] + "/" + s["id"] + "/operations/" + leased["operation_id"] + "/cancel",
            {},
            format="json",
        )
        assert cancelled.status_code == 200
    worker.join(10)
    assert not worker.is_alive(), "Callback did not release its database connection"
    assert "error" not in result, result.get("error")
    assert result["response"].status_code == 409
    assert EnvironmentOperation.objects.get(pk=leased["operation_id"]).status == "cancelled"
    env = Environment.objects.get(target_id=s["id"])
    assert env.state == "draft" and env.verified_revision is None


def test_environment_reject_requires_independent_role_and_blocks_execution(setup):
    from core.models import Membership

    s = setup
    verify(s)
    base = s["ep"] + "/" + s["id"]
    assert s["owner"].post(base + "/submit", {"revision": 1}, format="json").status_code == 200
    reviewer = client(s["approver"])
    requests = reviewer.get("/api/v1/environment-review-requests")
    assert [r["id"] for r in requests.data["results"]] == [s["id"]]
    assert s["owner"].get("/api/v1/environment-review-requests").data["count"] == 0
    decision = {
        "revision": 1,
        "reason": "This application belongs to another team; no authorization",
    }
    assert s["owner"].post(base + "/reject", decision, format="json").status_code == 403
    Membership.objects.create(project=s["run"].project, user=s["user"], role="security_approver")
    assert s["owner"].post(base + "/reject", decision, format="json").status_code == 403
    assert (
        reviewer.post(base + "/reject", {**decision, "revision": 9}, format="json").status_code
        == 409
    )
    assert (
        reviewer.post(base + "/reject", {**decision, "reason": ""}, format="json").status_code
        == 400
    )
    result = reviewer.post(base + "/reject", decision, format="json")
    assert result.status_code == 200, result.data
    assert result.data["state"] == "rejected"
    assert result.data["review_history"][-1]["reason"] == decision["reason"]
    env = Environment.objects.get(target_id=s["id"])
    assert not dast.ready(env.target)
    denied = s["owner"].post(
        f"/api/v1/projects/{s['run'].project_id}/dast/runs",
        {"target_id": s["id"], "scanner": "zap", "mode": "baseline"},
        format="json",
        HTTP_IDEMPOTENCY_KEY="rejected-environment",
    )
    assert denied.status_code == 400, denied.data
    assert reviewer.get("/api/v1/environment-review-requests").data["count"] == 0
    assert reviewer.post(base + "/approve", decision, format="json").status_code == 400
    assert s["owner"].post(base + "/submit", {"revision": 1}, format="json").status_code == 400
    assert (
        s["owner"].post(base + "/operations", {"kind": "check"}, format="json").status_code == 400
    )
    result = s["owner"].put(
        base, {**s["payload"], "revision": 1, "reason": "Corrected target scope"}, format="json"
    )
    assert result.status_code == 200 and result.data["revision"] == 2
    assert result.data["state"] == "draft"
    assert reviewer.post(base + "/approve", decision, format="json").status_code == 409
    assert AuditEvent.objects.filter(action="environment.rejected", resource_id=s["id"]).exists()


def test_external_creation_requests_review_without_allowing_scan(setup):
    from core.models import Group, GroupMembership, Membership

    s = setup
    template = copy.deepcopy(s["template"])
    template["mode"] = "existing"
    template["configuration"].update(allowed_cidrs=["10.42.0.0/16"], allowed_images=[])
    result = s["owner"].post(s["ep"] + "/templates", template, format="json")
    assert result.status_code == 201
    payload = {
        **s["payload"],
        "template_id": result.data["id"],
        "origin": "http://staging.corp.internal:8080",
        "application": {},
    }
    created = s["owner"].post(s["ep"], payload, format="json")
    assert created.status_code == 201 and created.data["review_requested"]
    s = {**s, "id": created.data["id"]}
    base = s["ep"] + "/" + s["id"]
    reviewer = client(s["approver"])
    assert reviewer.get("/api/v1/environment-review-requests").data["count"] == 1
    decision = {"revision": 1, "reason": "Owner authorized this project's staging endpoint"}
    assert reviewer.post(base + "/approve", decision, format="json").status_code == 200
    callback, url, _ = queue_and_lease(s)
    assert reviewer.post(base + "/reject", decision, format="json").status_code == 409
    body = check_body(s)
    body["binding"]["connection"] = {
        "mode": "existing",
        "gateway_host": "appsec-target",
        "gateway_port": 8080,
        "allowed_cidrs": ["10.42.0.0/16"],
    }
    body["binding"]["gateway_egress_network"] = "appsec-env-egress-" + s["id"].replace("-", "")
    assert callback.post(url + "/complete", body, format="json").status_code == 200
    assert reviewer.post(base + "/approve", decision, format="json").status_code == 200
    assert reviewer.get("/api/v1/environment-review-requests").data["count"] == 0
    env = Environment.objects.get(target_id=s["id"])
    assert dast.ready(env.target)
    changed = s["owner"].put(
        base, {**payload, "revision": 1, "reason": "Changed scope"}, format="json"
    )
    assert changed.status_code == 200 and changed.data["review_requested"]
    assert reviewer.get("/api/v1/environment-review-requests").data["count"] == 1
    # Approval authority inherited from a group is included; revoked authority disappears.
    project = s["run"].project
    group = Group.objects.create(organization=project.organization, name="Reviewers")
    project.group = group
    project.save()
    Membership.objects.filter(
        project=project, user=s["approver"], role="security_approver"
    ).delete()
    assert reviewer.get("/api/v1/environment-review-requests").data["count"] == 0
    GroupMembership.objects.create(group=group, user=s["approver"], role="security_approver")
    assert reviewer.get("/api/v1/environment-review-requests").data["count"] == 1


def test_administrative_environment_exception_is_explicit_audited_and_revocable(setup):
    from core.models import SystemAuditEvent

    s = setup
    s["user"].is_superuser = True
    s["user"].save()
    verify(s)
    base = s["ep"] + "/" + s["id"]
    assert s["owner"].post(base + "/submit", {"revision": 1}, format="json").status_code == 200
    decision = {
        "revision": 1,
        "reason": "Explicit system administrator exception for authorized target",
    }
    assert s["owner"].post(base + "/approve", decision, format="json").status_code == 403
    assert (
        client(s["approver"])
        .post(base + "/administrative-approve", decision, format="json")
        .status_code
        == 403
    )
    assert (
        s["owner"]
        .post(base + "/administrative-approve", {"revision": 1}, format="json")
        .status_code
        == 400
    )
    result = s["owner"].post(base + "/administrative-approve", decision, format="json")
    assert result.status_code == 200, result.data
    assert result.data["administrative_approval"]
    assert result.data["review_history"][-1]["decision"] == "admin_approved"
    assert SystemAuditEvent.objects.filter(action="environment.administrative_approval").exists()
    env = Environment.objects.get(target_id=s["id"])
    assert dast.ready(env.target)
    s["user"].is_superuser = False
    s["user"].save()
    env = Environment.objects.get(target_id=s["id"])
    assert not dast.ready(env.target)


def test_scanner_user_can_save_multiple_templates_without_inheriting_approval(setup):
    from core.models import Membership
    from django.contrib.auth import get_user_model

    s = setup
    assert approve(s).status_code == 200
    user = get_user_model().objects.create_user(username="scan-template-author")
    Membership.objects.create(project=s["run"].project, user=user, role="security_analyst")
    api = client(user)
    assert api.get(s["ep"] + "/catalog").data["can_manage"] is True
    ids = []
    for name in ["Daily baseline", "API regression"]:
        response = api.post(s["ep"], {**s["payload"], "name": name}, format="json")
        assert response.status_code == 201, response.data
        row = response.data
        ids.append(row["id"])
        assert row["state"] == "draft"
        assert row["approved_by"] is None
        env = Environment.objects.get(target_id=row["id"])
        assert not dast.ready(env.target)
        denied = api.post(
            s["ep"] + "/" + row["id"] + "/approve",
            {"revision": 1, "reason": "Cannot approve own template"},
            format="json",
        )
        assert denied.status_code == 403
    assert len(set(ids + [s["id"]])) == 3
    # An independently approved original remains reusable and unmodified.
    assert s["owner"].get(s["ep"] + "/" + s["id"]).data["state"] == "ready"
    viewer = get_user_model().objects.create_user(username="scan-template-viewer")
    Membership.objects.create(project=s["run"].project, user=viewer, role="viewer")
    assert client(viewer).post(s["ep"], s["payload"], format="json").status_code == 403


@pytest.mark.parametrize("ineligible", ["environment", "auth"])
def test_ineligible_worker_leaves_scan_queued_for_eligible_worker(setup, monkeypatch, ineligible):
    from core import runner_pools
    from core.dast_models import DastRun

    s = setup
    approve(s)
    response = s["owner"].post(
        f"/api/v1/projects/{s['run'].project_id}/dast/runs",
        {"target_id": s["id"], "scanner": "zap", "mode": "baseline"},
        format="json", HTTP_IDEMPOTENCY_KEY="worker-routing-regression",
    )
    assert response.status_code == 201, response.data
    caps = {"scanners": ["zap"], "capabilities": ["environment_gateway_v1"]}
    with monkeypatch.context() as patch:
        if ineligible == "environment":
            patch.setattr(runner_pools, "environment_worker", lambda env, runner: False)
        else:
            patch.setattr(dast, "uses_auth", lambda target: True)
            patch.setattr(dast, "has_permission", lambda *args: False)
        assert s["worker"].post("/api/v1/internal/dast/lease", caps, format="json").status_code == 204
    run = DastRun.objects.get(target_id=s["id"])
    assert run.status == "queued" and not run.diagnostic_code
    leased = s["worker"].post("/api/v1/internal/dast/lease", caps, format="json")
    assert leased.status_code == 200, leased.data


def test_revision_changed_before_environment_lease_has_diagnostics(setup):
    s = setup
    queued = s["owner"].post(
        s["ep"] + "/" + s["id"] + "/operations", {"kind": "provision"}, format="json"
    )
    assert queued.status_code == 201, queued.data
    env = Environment.objects.get(target_id=s["id"])
    env.target.revision += 1
    env.target.save(update_fields=["revision"])
    response = s["worker"].post(
        "/api/v1/internal/environments/lease",
        {"capabilities": ["env_onboarding_v1", "environment_gateway_v1"]}, format="json"
    )
    assert response.status_code == 204
    op = EnvironmentOperation.objects.get(environment=env)
    assert op.status == "failed"
    assert {c["code"] for c in op.checks} == {"scope_approval_changed", "not_run"}
    env.refresh_from_db()
    assert env.checks == op.checks


def test_target_gate_uses_approved_baseline_scanners_without_empty_pass(setup):
    from core import dast_gates

    s = setup
    approve(s)
    env = Environment.objects.get(target_id=s["id"])
    policy = dast_gates.target_policy(env.target)
    assert policy["required_scanners"] == ["zap"]
    row = dast_gates.evaluate(s["user"], s["run"].project_id, env.target_id)
    assert row.policy.document["required_scanners"] == ["zap"]
    assert any(r["code"] == "missing_scanner" for r in row.reasons)
    empty = {**policy, "required_scanners": []}
    status, reasons, _ = dast_gates.verdict(row.inputs, empty)
    assert status == "error"
    assert any(r["code"] == "baseline_scanners_not_approved" for r in reasons)
