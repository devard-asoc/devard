import copy
import json
from pathlib import Path

import certifi
import pytest
from core.dast_models import DastTarget
from core.models import AuditEvent, Membership
from core.runner_identities import digest
from core.runner_models import RunnerIdentity
from rest_framework.test import APIClient

from services.dast.auth_workflow import compile_auth_recipe
from tests.integration.test_dast import client
from tests.integration.test_dast import target as target
from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db(transaction=True)

RECIPE = {
    "version": 1,
    "variables": {},
    "steps": [
        {
            "method": "GET",
            "path": "/challenge",
            "extract": {"csrf": {"source": "json", "pointer": "/csrf"}},
        },
        {
            "method": "POST",
            "path": "/api/login",
            "body": {"username": "{{username}}", "password": "{{password}}", "csrf": "{{csrf}}"},
            "extract": {"accessToken": {"source": "json", "pointer": "/access_token"}},
        },
    ],
    "secrets": {"username": "username", "password": "value"},
    "result": {"type": "bearer", "variable": "accessToken"},
    "verify": {"path": "/private", "identity_field": "user", "expected": "fixture"},
    "session_ttl_seconds": 300,
    "max_refreshes": 3,
}


@pytest.fixture
def auth_target(target, settings):
    run, user, approver, owner, prefix, tid = target
    cfg = json.loads(settings.DAST_CONFIG_PATH.read_text())
    binding = cfg["networks"]["fixture"]
    binding["origin"] = "https://appsec-target:8443"
    pem = Path(certifi.where()).read_text().split("-----BEGIN CERTIFICATE-----", 1)[1]
    binding["tls_ca_pem"] = (
        "-----BEGIN CERTIFICATE-----"
        + pem.split("-----END CERTIFICATE-----", 1)[0]
        + "-----END CERTIFICATE-----"
    )
    binding["scanners"]["zap"] = binding["scanners"]["nuclei"]
    binding["allowed_modes"] = ["active", "workflow"]
    binding["auth"]["login"] = {
        "type": "form",
        "username": "private-fixture-user",
        "value": "private-password-never-public",
        "verify_path": "/private",
        "identity_field": "user",
        "expected": "fixture",
        "login_path": "/login",
        "cookie_name": "session",
    }
    settings.DAST_CONFIG_PATH.write_text(json.dumps(cfg))
    DastTarget.objects.filter(pk=tid).update(origin=binding["origin"])
    spec = {
        "openapi": "3.1.0",
        "paths": {"/private": {"get": {}}},
        "x-asoc-auth-workflow": copy.deepcopy(RECIPE),
    }
    endpoint = prefix + "/targets/" + str(tid) + "/workflow"
    response = owner.put(
        endpoint,
        {"revision": 1, "openapi": spec, "reason": "Configure API login", "auth_ref": "login"},
        format="json",
    )
    assert response.status_code == 200, response.data
    return run, user, approver, owner, prefix, tid, spec


def approve_and_queue(auth_target, scanner="zap", mode="baseline"):
    run, user, approver, owner, prefix, tid, spec = auth_target
    approved = client(approver).post(
        prefix + "/targets/" + str(tid) + "/approve",
        {"reason": "Independent API login review"},
        format="json",
    )
    assert approved.status_code == 200, approved.data
    response = owner.post(
        prefix + "/runs",
        {"target_id": str(tid), "scanner": scanner, "mode": mode},
        format="json",
        HTTP_IDEMPOTENCY_KEY="auth-workflow",
    )
    return response


def enroll_worker(auth_target):
    run, user, approver, *_ = auth_target
    token = "asoc_runner_" + "w" * 43
    RunnerIdentity.objects.create(
        project=run.project,
        created_by=user,
        admission="approved", admitted_by=approver,
        name="auth-workflow-worker",
        scanners=["zap"],
        token_sha256=digest(token),
    )
    worker = APIClient()
    worker.credentials(HTTP_AUTHORIZATION="Bearer " + token)
    return worker


def test_auth_recipe_metadata_credential_references_and_revision(auth_target):
    _, _, approver, owner, prefix, tid, spec = auth_target
    endpoint = prefix + "/targets/" + str(tid) + "/workflow"
    public = owner.get(endpoint)
    assert public.status_code == 200
    assert public.data["auth_ref"] == "login"
    assert {"ref": "login", "type": "form", "has_username": True} in public.data["auth_profiles"]
    assert "private-password-never-public" not in json.dumps(public.data)
    assert "private-fixture-user" not in json.dumps(public.data)
    assert client(approver).get(endpoint).status_code == 403
    row = next(
        row for row in owner.get(prefix + "/targets").data["results"] if str(row["id"]) == str(tid)
    )
    assert row["auth_method"] == "api_workflow" and row["auth_workflow_steps"] == 2
    assert "private-password-never-public" not in json.dumps(row, default=str)
    client(approver).post(
        prefix + "/targets/" + str(tid) + "/approve", {"reason": "Reviewed"}, format="json"
    )
    update = owner.put(
        endpoint,
        {"revision": 2, "openapi": spec, "reason": "Refresh recipe metadata", "auth_ref": "login"},
        format="json",
    )
    assert update.status_code == 200
    t = DastTarget.objects.get(pk=tid)
    assert t.revision == 3 and t.approved_by_id is None
    assert (
        owner.put(
            endpoint,
            {"revision": 2, "openapi": spec, "reason": "Stale", "auth_ref": "login"},
            format="json",
        ).status_code
        == 409
    )


@pytest.mark.parametrize(
    "mutation",
    ["unknown_field", "missing_username", "outside_origin", "http", "overlap", "cookie_injection"],
)
def test_invalid_auth_recipes_and_secret_bindings_fail_closed(auth_target, settings, mutation):
    _, _, _, owner, prefix, tid, spec = auth_target
    spec = copy.deepcopy(spec)
    recipe = spec["x-asoc-auth-workflow"]
    ref = "login"
    if mutation == "unknown_field":
        recipe["secrets"]["password"] = "arbitrary-secret-path"
    if mutation == "missing_username":
        ref = "bearer"
    if mutation == "outside_origin":
        recipe["steps"][1]["path"] = "https://outside.invalid/login"
    if mutation == "overlap":
        recipe["variables"]["password"] = "override"
    if mutation == "cookie_injection":
        recipe["result"] = {
            "type": "cookie",
            "variable": "accessToken",
            "cookie_name": "session\r\nX-Injected: value",
        }
    if mutation == "http":
        cfg = json.loads(settings.DAST_CONFIG_PATH.read_text())
        cfg["networks"]["fixture"]["origin"] = "http://appsec-target:8080"
        settings.DAST_CONFIG_PATH.write_text(json.dumps(cfg))
        DastTarget.objects.filter(pk=tid).update(origin="http://appsec-target:8080")
    response = owner.put(
        prefix + "/targets/" + str(tid) + "/workflow",
        {"revision": 2, "openapi": spec, "auth_ref": ref, "reason": "Invalid login recipe"},
        format="json",
    )
    assert response.status_code == 400, response.data
    assert "private-password-never-public" not in json.dumps(response.data)
    assert DastTarget.objects.get(pk=tid).revision == 2


def test_auth_recipe_is_leased_only_to_capable_authorized_worker(auth_target):
    queued = approve_and_queue(auth_target)
    assert queued.status_code == 201, queued.data
    worker = enroll_worker(auth_target)
    endpoint = "/api/v1/internal/dast/lease"
    assert worker.post(endpoint, {"scanners": ["zap"]}, format="json").status_code == 204
    assert (
        worker.post(
            endpoint, {"scanners": ["zap"], "capabilities": ["stateful_workflow_v1"]}, format="json"
        ).status_code
        == 204
    )
    leased = worker.post(
        endpoint, {"scanners": ["zap"], "capabilities": ["api_auth_workflow_v1"]}, format="json"
    )
    assert leased.status_code == 200, leased.data
    assert leased.data["auth"]["secret_variables"] == {
        "username": "private-fixture-user",
        "password": "private-password-never-public",
    }
    assert leased.data["auth"]["verify_path"] == "/private"
    assert "private-password-never-public" not in json.dumps(leased.data["openapi"])


def receipt():
    return {
        "steps": [
            {
                "path": op["path"],
                "method": op["method"],
                "status": 200,
                "outcome": "passed",
                "diagnostic": "",
                "assertions": [],
                "extracted": list(op["workflow"].get("extract", {})),
            }
            for op in compile_auth_recipe(RECIPE)
        ],
        "refreshes": 0,
        "verified": True,
    }


def lease_for_completion(auth_target):
    queued = approve_and_queue(auth_target)
    assert queued.status_code == 201
    worker = enroll_worker(auth_target)
    leased = worker.post(
        "/api/v1/internal/dast/lease",
        {"scanners": ["zap"], "capabilities": ["api_auth_workflow_v1"]},
        format="json",
    )
    assert leased.status_code == 200, leased.data
    worker.credentials(HTTP_AUTHORIZATION="Bearer " + leased.data["capability"])
    return worker, "/api/v1/internal/dast/runs/" + leased.data["run_id"] + "/complete"


def test_completed_scan_requires_verified_auth_evidence_and_no_extra_data(auth_target):
    worker, endpoint = lease_for_completion(auth_target)
    health = {"status_code": 200, "auth_verified": True}
    body = {"status": "completed", "results": [], "report_sha256": "b" * 64, "health": health}
    assert worker.post(endpoint, body, format="json").status_code == 400
    health["auth_workflow"] = receipt()
    health["auth_workflow"]["verified"] = False
    assert worker.post(endpoint, body, format="json").status_code == 400
    health["auth_workflow"]["verified"] = True
    health["auth_workflow"]["token"] = "leak"
    assert worker.post(endpoint, body, format="json").status_code == 400
    del health["auth_workflow"]["token"]
    health["auth_workflow"]["steps"][0]["body"] = "leak"
    assert worker.post(endpoint, body, format="json").status_code == 400
    del health["auth_workflow"]["steps"][0]["body"]
    response = worker.post(endpoint, body, format="json")
    assert response.status_code == 200, response.data
    assert response.data["status"] == "completed"


def test_failed_login_has_actionable_safe_diagnostic_without_fake_http_status(auth_target):
    worker, endpoint = lease_for_completion(auth_target)
    body = {
        "status": "failed",
        "results": [],
        "diagnostic_code": "auth_workflow_failed",
        "health": {
            "auth_verified": False,
            "auth_workflow": {"steps": [], "refreshes": 0, "verified": False},
        },
    }
    response = worker.post(endpoint, body, format="json")
    assert response.status_code == 200, response.data
    assert response.data["status"] == "failed"
    assert "status_code" not in response.data["health"]


def test_auth_use_permission_and_unsupported_nuclei_transport_are_explicit(auth_target):
    run, user, approver, owner, prefix, tid, spec = auth_target
    assert approve_and_queue(auth_target, scanner="nuclei").status_code == 400
    Membership.objects.filter(project=run.project, user=user, role="security_analyst").delete()
    response = owner.post(
        prefix + "/runs",
        {"target_id": str(tid), "scanner": "zap", "mode": "baseline"},
        format="json",
        HTTP_IDEMPOTENCY_KEY="no-auth-use",
    )
    assert response.status_code == 403


def test_create_validates_secret_reference_and_active_run_locks_auth_changes(auth_target):
    run, _, _, owner, prefix, tid, spec = auth_target
    payload = {
        "name": "API authentication target",
        "network_ref": "fixture",
        "auth_ref": "missing-reference",
        "openapi": spec,
    }
    assert owner.post(prefix + "/targets", payload, format="json").status_code == 400
    payload["auth_ref"] = "login"
    created = owner.post(prefix + "/targets", payload, format="json")
    assert created.status_code == 201, created.data
    assert created.data["auth_method"] == "api_workflow"
    assert approve_and_queue(auth_target).status_code == 201
    response = owner.put(
        prefix + "/targets/" + str(tid) + "/workflow",
        {"revision": 2, "openapi": spec, "auth_ref": "bearer", "reason": "Change login identity"},
        format="json",
    )
    assert response.status_code == 409
    target = DastTarget.objects.get(pk=tid)
    assert target.auth_ref == "login" and target.revision == 2
    audit = json.dumps(list(AuditEvent.objects.filter(project=run.project).values()), default=str)
    assert "private-password-never-public" not in audit
    assert "private-fixture-user" not in audit


def test_authentication_credentials_are_redacted_from_finding_results(auth_target):
    worker, endpoint = lease_for_completion(auth_target)
    result = {
        "template_id": "fixture-auth",
        "title": "private-password-never-public exposed",
        "severity": "high",
        "endpoint": "https://appsec-target:8443/private",
        "description": "private-fixture-user private-password-never-public",
    }
    response = worker.post(
        endpoint,
        {
            "status": "completed",
            "results": [result],
            "health": {"status_code": 200, "auth_verified": True, "auth_workflow": receipt()},
        },
        format="json",
    )
    assert response.status_code == 200, response.data
    from core.dast_models import DastOccurrence

    occurrence = DastOccurrence.objects.get(run_id=response.data["id"])
    persisted = json.dumps(occurrence.__dict__, default=str)
    assert "private-password-never-public" not in persisted
    assert "private-fixture-user" not in persisted
    assert "[REDACTED]" in persisted
