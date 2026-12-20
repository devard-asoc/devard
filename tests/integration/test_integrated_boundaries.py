"""Independent API acceptance of current integrated source; no scanner success claims.

Run with POSTGRES_DB=appsec_acceptance to avoid another agent's test database.
"""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from threading import Event

import pytest
from core import dast
from core.dast_models import DastOccurrence, DastRun
from core.models import Finding, Membership, Organization, Project
from core.runner_identities import digest
from core.runner_models import RunnerIdentity
from django.contrib.auth import get_user_model
from django.db import close_old_connections, transaction
from django.utils import timezone
from jsonschema import Draft202012Validator, FormatChecker
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job
from tests.integration.test_gates import complete as _complete_gate

complete_gate = _complete_gate

pytestmark = pytest.mark.django_db(transaction=True)
AUTH_SECRET = "fixture-auth-token-never-publish"


def human(user):
    c = APIClient()
    c.force_authenticate(user)
    c.raise_request_exception = False
    return c


def machine(token):
    c = APIClient()
    c.credentials(HTTP_AUTHORIZATION="Bearer " + token)
    c.raise_request_exception = False
    return c


@pytest.fixture
def boundary(settings, tmp_path):
    users = {
        name: get_user_model().objects.create_user(username=name)
        for name in ["owner", "approver", "analyst", "viewer", "foreign"]
    }
    org = Organization.objects.create(name="Independent acceptance")
    a = Project.objects.create(name="Project A", organization=org)
    b = Project.objects.create(name="Project B", organization=org)
    for user, role in [
        ("owner", "owner"),
        ("approver", "security_approver"),
        ("analyst", "security_analyst"),
        ("viewer", "viewer"),
    ]:
        Membership.objects.create(project=a, user=users[user], role=role)
    Membership.objects.create(project=b, user=users["foreign"], role="owner")
    profile = {
        "image": "fixture/nuclei@sha256:" + "a" * 64,
        "license_reviewed": True,
        "platform": "linux/arm64",
        "scanner_version": "fixture",
        "rules_sha256": "b" * 64,
    }
    path = tmp_path / "dast.json"
    path.write_text(
        json.dumps(
            {
                "networks": {
                    "a": {
                        "project_id": str(a.id),
                        "origin": "http://appsec-target:8080",
                        "network": "appsec-dast-a",
                        "isolation": "internal-single-target",
                        "target_container": "target-a",
                        "scanners": {
                            "nuclei": profile,
                            "zap": {**profile, "image": "fixture/zap@sha256:" + "a" * 64},
                        },
                        "auth": {
                            "session": {
                                "type": "bearer",
                                "value": AUTH_SECRET,
                                "verify_path": "/identity",
                                "identity_field": "name",
                                "expected": "acceptance",
                            }
                        },
                    },
                    "b": {
                        "project_id": str(b.id),
                        "origin": "http://appsec-target:8080",
                        "network": "appsec-dast-b",
                        "isolation": "internal-single-target",
                        "target_container": "target-b",
                        "scanners": {"nuclei": profile},
                    },
                }
            }
        )
    )
    path.chmod(0o600)
    settings.DAST_CONFIG_PATH = path
    owner = human(users["owner"])
    base = f"/api/v1/projects/{a.id}/dast"
    target = owner.post(
        base + "/targets",
        {"name": "Approved target", "network_ref": "a", "auth_ref": "session"},
        format="json",
    )
    assert target.status_code == 201, target.data
    approved = human(users["approver"]).post(
        base + f"/targets/{target.data['id']}/approve",
        {"reason": "Independent scoped approval"},
        format="json",
    )
    assert approved.status_code == 200, approved.data
    token = "asoc_runner_" + "a" * 43
    runner = RunnerIdentity.objects.create(
        project=a,
        created_by=users["owner"],
        admission="approved", admitted_by=users["approver"],
        name="DAST acceptance",
        scanners=["nuclei", "zap"],
        token_sha256=digest(token),
    )
    denied = owner.post(
        base + "/runs",
        {"target_id": str(target.data["id"]), "scanner": "nuclei"},
        format="json",
        HTTP_IDEMPOTENCY_KEY="missing-authprofile-authority",
    )
    assert denied.status_code == 403
    Membership.objects.create(project=a, user=users["owner"], role="security_analyst")
    created = owner.post(
        base + "/runs",
        {"target_id": str(target.data["id"]), "scanner": "nuclei"},
        format="json",
        HTTP_IDEMPOTENCY_KEY="acceptance-run",
    )
    assert created.status_code == 201, created.data
    lease = machine(token).post(
        "/api/v1/internal/dast/lease", {"scanners": ["nuclei"]}, format="json"
    )
    assert lease.status_code == 200, lease.data
    return users, a, b, owner, base, target.data, runner, token, lease.data


def report(**changes):
    result = {
        "template_id": "fixture-header",
        "title": "Missing security header",
        "severity": "medium",
        "endpoint": "http://appsec-target:8080/",
        "method": "GET",
        "cwe": "CWE-693",
        "matcher": "header",
        "description": "Bounded fixture evidence",
        "remediation": "Set the header",
    }
    return {
        "status": "completed",
        "diagnostic_code": "",
        "results": [result],
        "health": {"status_code": 200, "auth_verified": True},
        **changes,
    }


def complete(boundary, payload):
    lease = boundary[-1]
    return machine(lease["capability"]).post(
        "/api/v1/internal/dast/runs/" + lease["run_id"] + "/complete", payload, format="json"
    )


def test_dast_cross_role_and_project_actions_cannot_widen_target_scope(boundary):
    users, a, b, owner, base, target, runner, token, lease = boundary
    assert (
        human(users["viewer"])
        .post(base + "/targets", {"name": "No", "network_ref": "a"}, format="json")
        .status_code
        == 403
    )
    assert (
        human(users["viewer"])
        .post(
            base + "/runs",
            {"target_id": target["id"], "scanner": "nuclei"},
            format="json",
            HTTP_IDEMPOTENCY_KEY="viewer",
        )
        .status_code
        == 403
    )
    assert (
        human(users["owner"])
        .post(base + f"/targets/{target['id']}/approve", {"reason": "Self approval"}, format="json")
        .status_code
        == 403
    )
    assert (
        human(users["approver"])
        .post(
            base + "/runs",
            {"target_id": target["id"], "scanner": "nuclei"},
            format="json",
            HTTP_IDEMPOTENCY_KEY="approver",
        )
        .status_code
        == 403
    )
    assert (
        owner.post(
            base + "/targets", {"name": "Cross project", "network_ref": "b"}, format="json"
        ).status_code
        == 400
    )
    assert human(users["foreign"]).get(base + "/runs").status_code == 404
    assert owner.get(f"/api/v1/projects/{b.id}/dast/runs").status_code == 404
    assert owner.post(
        "/api/v1/internal/dast/lease", {"scanners": ["nuclei"]}, format="json"
    ).status_code in {401, 403}
    changed = report()
    changed["results"][0]["endpoint"] = "http://foreign-target:8080/"
    rejected = complete(boundary, changed)
    assert rejected.status_code == 400 and not Finding.objects.exists()


@pytest.mark.parametrize(
    "health",
    [
        {"status_code": 200, "auth_verified": "yes"},
        {"status_code": 200, "auth_verified": True, "latency_ms": {"secret": AUTH_SECRET}},
    ],
)
def test_malformed_authenticated_health_never_commits_partial_findings(boundary, health):
    response = complete(boundary, report(health=health))
    assert response.status_code == 400
    assert not Finding.objects.exists() and not DastOccurrence.objects.exists()
    run = DastRun.objects.get(id=boundary[-1]["run_id"])
    assert run.status == "running" and not run.finished_at and not run.report_sha256


@pytest.mark.parametrize(
    "changes",
    [
        {"status": []},
        {"diagnostic_code": None},
        {"diagnostic_code": {"secret": AUTH_SECRET}},
        {"health": []},
        {
            "results": [
                {
                    "template_id": "x",
                    "title": "x",
                    "severity": "medium",
                    "endpoint": "http://[invalid",
                }
            ]
        },
        {
            "results": [
                {
                    "template_id": "x",
                    "title": "x",
                    "severity": [],
                    "endpoint": "http://appsec-target:8080/",
                }
            ]
        },
    ],
)
def test_malformed_authenticated_envelope_is_400_without_writes(boundary, changes):
    response = complete(boundary, report(**changes))
    assert response.status_code == 400
    assert not Finding.objects.exists() and not DastOccurrence.objects.exists()


def test_revoked_dast_runner_cannot_commit_or_poll_existing_capability(boundary):
    users, a, b, owner, base, target, runner, token, lease = boundary
    revoked = owner.post(f"/api/v1/projects/{a.id}/runners/{runner.id}/revoke", {}, format="json")
    assert revoked.status_code == 200
    assert complete(boundary, report()).status_code in {401, 403}
    assert machine(lease["capability"]).post(
        "/api/v1/internal/dast/runs/" + lease["run_id"] + "/state", {}, format="json"
    ).status_code in {401, 403}
    assert machine(token).post(
        "/api/v1/internal/dast/lease", {"scanners": ["nuclei"]}, format="json"
    ).status_code in {401, 403}
    assert not Finding.objects.exists()


def test_callback_waiting_behind_cancellation_cannot_resurrect_run(boundary, monkeypatch):
    users, a, b, owner, base, target, runner, token, lease = boundary
    fetched = Event()
    original = dast.DastRun.objects.select_related

    def observe(*args, **kwargs):
        query = original(*args, **kwargs)
        get = query.get

        def observed_get(*a, **kw):
            result = get(*a, **kw)
            fetched.set()
            return result

        query.get = observed_get
        return query

    monkeypatch.setattr(dast.DastRun.objects, "select_related", observe)

    def callback():
        close_old_connections()
        try:
            return complete(boundary, report()).status_code
        finally:
            close_old_connections()

    with ThreadPoolExecutor(1) as pool:
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=a.id)
            future = pool.submit(callback)
            assert fetched.wait(timeout=3)
            cancelled = owner.post(base + "/runs/" + lease["run_id"] + "/cancel", {}, format="json")
            assert cancelled.status_code == 200
        response = future.result(timeout=5)
    assert response in {401, 403, 409}
    assert not Finding.objects.exists()
    assert DastRun.objects.get(id=lease["run_id"]).status == "cancelled"


@pytest.mark.parametrize(
    "health",
    [
        {},
        {"status_code": 401, "auth_verified": False},
        {"status_code": 200, "auth_verified": False},
    ],
)
def test_completed_authenticated_run_requires_actual_preflight_evidence(boundary, health):
    response = complete(boundary, report(health=health))
    assert response.status_code == 400
    assert not Finding.objects.exists()


def test_finalized_report_is_immutable_and_repeated_same_result_is_idempotent(boundary):
    first = complete(boundary, report())
    assert first.status_code == 200
    run = DastRun.objects.get(id=boundary[-1]["run_id"])
    saved = run.report_sha256
    same = complete(boundary, report())
    assert same.status_code == 200
    changed = report()
    changed["results"][0]["title"] = "Altered historical evidence"
    denied = complete(boundary, changed)
    assert denied.status_code == 409
    run.refresh_from_db()
    assert run.report_sha256 == saved
    assert Finding.objects.count() == 1 and DastOccurrence.objects.count() == 1


def test_authentication_value_is_redacted_before_findings_storage_and_reads(boundary):
    payload = report()
    payload["results"][0]["description"] = "Evidence reflects " + AUTH_SECRET
    response = complete(boundary, payload)
    assert response.status_code == 200
    occurrence = DastOccurrence.objects.get()
    assert AUTH_SECRET not in occurrence.description and "[REDACTED]" in occurrence.description
    view = boundary[3].get(boundary[4] + "/runs")
    assert AUTH_SECRET not in view.content.decode()


def test_concurrent_changed_report_cannot_rewrite_first_committed_result(boundary, monkeypatch):
    users, a, b, owner, base, target, runner, token, lease = boundary
    fetched = Event()
    original = dast.DastRun.objects.select_related

    def observe(*args, **kwargs):
        query = original(*args, **kwargs)
        get = query.get

        def observed_get(*a, **kw):
            result = get(*a, **kw)
            fetched.set()
            return result

        query.get = observed_get
        return query

    monkeypatch.setattr(dast.DastRun.objects, "select_related", observe)
    changed = report()
    changed["results"][0]["title"] = "Concurrent altered evidence"

    def callback():
        close_old_connections()
        try:
            return complete(boundary, changed).status_code
        finally:
            close_old_connections()

    with ThreadPoolExecutor(1) as pool:
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=a.id)
            future = pool.submit(callback)
            assert fetched.wait(timeout=3)
            assert complete(boundary, report()).status_code == 200
        assert future.result(timeout=5) == 409
    assert Finding.objects.get().title == "Missing security header"
    assert DastOccurrence.objects.count() == 1


def test_dast_revocation_waits_for_admitted_complete_then_denies_capability(boundary, monkeypatch):
    users, a, b, owner, base, target, runner, token, lease = boundary
    admitted = Event()
    release = Event()
    revoking = Event()
    original = dast.binding

    def gated_binding(target):
        admitted.set()
        if not release.wait(timeout=5):
            raise RuntimeError("test admission barrier timeout")
        return original(target)

    monkeypatch.setattr(dast, "binding", gated_binding)

    def callback():
        close_old_connections()
        try:
            return complete(boundary, report()).status_code
        finally:
            close_old_connections()

    def revoke():
        close_old_connections()
        revoking.set()
        try:
            return (
                human(users["owner"])
                .post(f"/api/v1/projects/{a.id}/runners/{runner.id}/revoke", {}, format="json")
                .status_code
            )
        finally:
            close_old_connections()

    with ThreadPoolExecutor(2) as pool:
        callback_result = pool.submit(callback)
        assert admitted.wait(timeout=3)
        revoke_result = pool.submit(revoke)
        assert revoking.wait(timeout=3)
        try:
            assert not revoke_result.done()
        finally:
            release.set()
        assert callback_result.result(timeout=5) == 200
        assert revoke_result.result(timeout=5) == 200
    assert complete(boundary, report()).status_code in {401, 403}
    assert DastRun.objects.get(id=lease["run_id"]).status == "completed"


def test_v2_accepted_risk_response_matches_contract_and_v1_still_blocks(complete_gate):
    from core import gates

    run, user, viewer = complete_gate
    finding = Finding.objects.get()
    approver = get_user_model().objects.create_user(username="gate-approver")
    Membership.objects.create(project=run.project, user=approver, role="security_approver")
    request = human(user).post(
        f"/api/v1/findings/{finding.id}/waivers",
        {
            "snapshot_id": str(run.snapshot_id),
            "rationale": "Explicit temporary acceptance of this exact source risk",
            "compensating_controls": "Access restricted until a reviewed remediation is deployed",
            "expires_at": (timezone.now() + timedelta(hours=2)).isoformat(),
        },
        format="json",
    )
    assert request.status_code == 201, request.data
    approved = human(approver).post(
        f"/api/v1/waivers/{request.data['id']}/decision",
        {
            "decision": "approve",
            "reason": "Reviewed independent compensating controls",
            "expected_revision": 0,
        },
        format="json",
    )
    assert approved.status_code == 200, approved.data
    response = human(user).post("/api/v1/gates/evaluate", {"run_id": str(run.id)}, format="json")
    assert response.status_code == 201 and response.data["status"] == "pass", response.data
    assert any(
        r["code"] == "risk_accepted" and str(r["waiver_id"]) == str(request.data["id"])
        for r in response.data["reasons"]
    )
    spec = json.loads(Path("packages/contracts/openapi.json").read_text())
    Draft202012Validator(
        {"$ref": "#/components/schemas/GateEvaluation", "components": spec["components"]},
        format_checker=FormatChecker(),
    ).validate(json.loads(response.content))
    from core.models import GateEvaluation

    saved = GateEvaluation.objects.get(id=response.data["id"])
    assert gates.verdict(saved.inputs, gates.LEGACY_POLICIES["static-zip-v1"])[0] == "fail"
    revoked = human(approver).post(
        f"/api/v1/waivers/{request.data['id']}/revoke",
        {"reason": "Controls changed; reanalysis required", "expected_revision": 1},
        format="json",
    )
    assert revoked.status_code == 200
    assert human(viewer).get("/api/v1/gates/" + str(saved.id)).data["status"] == "expired"
    saved.refresh_from_db()
    assert saved.status == "pass"


def test_same_finding_report_with_changed_health_is_a_conflicting_finalize(boundary):
    first = complete(boundary, report())
    assert first.status_code == 200
    changed = report()
    changed["health"]["latency_ms"] = 99
    response = complete(boundary, changed)
    assert response.status_code == 409


def test_repeated_dast_detection_updates_risk_and_preserves_per_run_severity(boundary):
    users, a, b, owner, base, target, runner, token, lease = boundary
    assert complete(boundary, report()).status_code == 200
    before = Finding.objects.get()
    last_seen = before.last_seen
    created = owner.post(
        base + "/runs",
        {"target_id": target["id"], "scanner": "nuclei"},
        format="json",
        HTTP_IDEMPOTENCY_KEY="new-detection",
    )
    assert created.status_code == 201, created.data
    next_lease = machine(token).post(
        "/api/v1/internal/dast/lease", {"scanners": ["nuclei"]}, format="json"
    )
    assert next_lease.status_code == 200
    changed = list(boundary)
    changed[-1] = next_lease.data
    payload = report()
    payload["results"][0]["severity"] = "critical"
    assert complete(tuple(changed), payload).status_code == 200
    current = Finding.objects.get()
    assert (
        current.id == before.id and current.severity == "critical" and current.last_seen > last_seen
    )
    old = DastOccurrence.objects.get(run_id=lease["run_id"])
    new = DastOccurrence.objects.get(run_id=next_lease.data["run_id"])
    assert getattr(old, "severity", old.evidence.get("severity")) == "medium"
    assert getattr(new, "severity", new.evidence.get("severity")) == "critical"


def test_dast_gate_expires_when_authenticated_runner_authority_is_removed(boundary):
    users, a, b, owner, base, target, runner, token, lease = boundary
    assert complete(boundary, report()).status_code == 200
    queued = owner.post(
        base + "/runs",
        {"target_id": target["id"], "scanner": "zap"},
        format="json",
        HTTP_IDEMPOTENCY_KEY="zap-for-target-gate",
    )
    assert queued.status_code == 201, queued.data
    leased = machine(token).post(
        "/api/v1/internal/dast/lease", {"scanners": ["zap"]}, format="json"
    )
    assert leased.status_code == 200, leased.data
    changed = list(boundary)
    changed[-1] = leased.data
    assert complete(tuple(changed), report()).status_code == 200
    gate = owner.post(base + f"/targets/{target['id']}/gate", {}, format="json")
    assert gate.status_code == 201 and gate.data["status"] == "pass", gate.data
    Membership.objects.filter(project=a, user=users["owner"], role="security_analyst").delete()
    current = owner.get(base + f"/targets/{target['id']}/gate")
    assert current.status_code == 200 and current.data["latest"]["status"] == "expired", (
        current.data
    )
    from core.dast_gate_models import DastGateEvaluation

    assert DastGateEvaluation.objects.get(id=gate.data["id"]).status == "pass"


def test_mixed_openapi_report_requires_partial_and_allowed_endpoint(boundary):
    users, _, _, owner, base, _, _, token, _ = boundary
    created = owner.post(
        base + "/targets",
        {
            "name": "Mixed operations",
            "network_ref": "a",
            "openapi": {"openapi": "3.1.0", "paths": {"/status": {"get": {}, "post": {}}}},
        },
        format="json",
    )
    target_id = str(created.data["id"])
    assert (
        human(users["approver"])
        .post(
            f"{base}/targets/{target_id}/approve",
            {"reason": "Independent review"},
            format="json",
        )
        .status_code
        == 200
    )
    assert complete(boundary, report()).status_code == 200
    assert (
        owner.post(
            base + "/runs",
            {"target_id": target_id, "scanner": "nuclei"},
            format="json",
            HTTP_IDEMPOTENCY_KEY="limited",
        ).status_code
        == 201
    )
    lease = machine(token).post(
        "/api/v1/internal/dast/lease", {"scanners": ["nuclei"]}, format="json"
    )
    api = machine(lease.data["capability"])
    endpoint = "/api/v1/internal/dast/runs/" + lease.data["run_id"] + "/complete"
    assert api.post(endpoint, report(), format="json").status_code == 400
    payload = report(status="partial")
    payload["results"][0]["endpoint"] = "http://appsec-target:8080/undeclared"
    assert api.post(endpoint, payload, format="json").status_code == 400
    payload["results"][0]["endpoint"] = "http://appsec-target:8080/status"
    assert api.post(endpoint, payload, format="json").data["coverage"] == "partial"
