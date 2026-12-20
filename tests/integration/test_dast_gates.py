"""Target gate fixtures isolate policy; real DAST runtime is verified separately."""

import json
from datetime import timedelta

import pytest
from core import dast_gates as gate
from core.dast_gate_models import DastGateEvaluation
from core.dast_models import DastOccurrence, DastRun, DastTarget
from core.models import AuditEvent, Finding, Membership, SecurityHold
from core.runner_models import RunnerIdentity
from django.utils import timezone
from rest_framework.test import APIClient

from tests.integration.test_dast import client
from tests.integration.test_dast import target as target
from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def complete(target, settings):
    run, user, viewer, c, prefix, id = target
    Membership.objects.get_or_create(project=run.project, user=user, role="security_analyst")
    config = json.loads(settings.DAST_CONFIG_PATH.read_text())
    config["networks"]["fixture"]["scanners"]["zap"] = {
        "image": "fixture/zap@sha256:" + "b" * 64,
        "license_reviewed": True,
    }
    settings.DAST_CONFIG_PATH.write_text(json.dumps(config))
    response = client(viewer).post(
        prefix + "/targets/" + str(id) + "/approve",
        {"reason": "Independent target network approval"},
        format="json",
    )
    assert response.status_code == 200
    t = DastTarget.objects.select_related("project", "approved_by", "created_by").get(id=id)
    runner = RunnerIdentity.objects.create(
        project=run.project,
        created_by=user,
        admission="approved", admitted_by=viewer,
        name="DAST fixture",
        scanners=["nuclei", "zap"],
        token_sha256="f" * 64,
    )
    proof = gate.binding_fingerprint(t)
    for scanner in ["nuclei", "zap"]:
        DastRun.objects.create(
            target=t,
            created_by=user,
            target_revision=t.revision,
            scanner=scanner,
            profile=gate.expected_profile(t, scanner, proof),
            idempotency_key=scanner,
            request_sha256="e" * 64,
            status="completed",
            coverage="complete",
            runner=runner,
            runner_revision=runner.revision,
            deadline=timezone.now() + timedelta(minutes=10),
            finished_at=timezone.now() - timedelta(seconds=1),
            report_sha256="c" * 64,
            finalize_sha256="d" * 64,
            health={"status_code": 200, "auth_verified": True},
        )
    return t, user, viewer, settings, runner


def test_target_pass_is_immutable_bounded_and_not_code_authorization(complete):
    target, user, viewer, settings, runner = complete
    result = gate.evaluate(user, target.project_id, target.id)
    assert result.status == "pass" and result.expires_at < timezone.now() + timedelta(hours=24)
    assert result.input_sha256 == gate.digest(result.inputs)
    assert gate.verdict(result.inputs, result.policy.document) == (
        result.status,
        result.reasons,
        result.expires_at,
    )
    assert gate.metadata(result)["authorization_scope"] == "target-only"
    assert gate.metadata(result)["code_merge_authorization"] is False
    assert result.inputs["deployment_provenance"] == "unknown"
    assert "synthetic-auth-token" not in json.dumps(result.inputs)
    # A healthcheck has no coverage and cannot replace a baseline or invalidate a pass.
    DastRun.objects.create(
        target=target,
        created_by=user,
        target_revision=1,
        scanner="nuclei",
        profile={"mode": "healthcheck"},
        idempotency_key="health",
        request_sha256="e" * 64,
        status="completed",
        coverage="complete",
        finished_at=timezone.now(),
    )
    assert gate.metadata(result)["status"] == "pass"


def test_frozen_occurrence_severity_controls_gate_not_mutable_finding(complete):
    target, user, viewer, settings, runner = complete
    run = DastRun.objects.get(target=target, scanner="nuclei")
    finding = Finding.objects.create(
        project=target.project,
        title="HTTP issue",
        rule_id="fixture",
        path="/api",
        severity="low",
        fingerprint="a" * 64,
    )
    evidence = {
        "severity": "high",
        "title": "HTTP issue",
        "profile_sha256": gate.digest(run.profile),
        "matcher": "fixture",
        "deployment_provenance": "unknown",
    }
    DastOccurrence.objects.create(
        run=run, finding=finding, template_id="fixture", endpoint="/api", evidence=evidence
    )
    result = gate.evaluate(user, target.project_id, target.id)
    assert result.status == "fail" and any(r["code"] == "blocking_severity" for r in result.reasons)
    Finding.objects.filter(id=finding.id).update(
        severity="info", status="resolved", disposition="false_positive"
    )
    assert gate.evaluate(user, target.project_id, target.id).status == "fail"
    assert gate.verdict(result.inputs, result.policy.document)[0] == "fail"


@pytest.mark.parametrize(
    "case,code",
    [
        ("missing", "missing_scanner"),
        ("partial", "incomplete_scanner"),
        ("auth", "target_auth_unverified"),
        ("scope", "target_scan_scope_changed"),
        ("proof", "scanner_profile_or_auth_changed"),
        ("image", "scanner_profile_or_auth_changed"),
        ("runner", "runner_authority_changed"),
        ("report", "report_provenance_missing"),
        ("unknown", "unknown_severity"),
    ],
)
def test_incomplete_stale_unknown_or_unauthenticated_evidence_never_passes(complete, case, code):
    target, user, viewer, settings, runner = complete
    run = DastRun.objects.get(target=target, scanner="zap")
    if case == "missing":
        run.delete()
    elif case == "partial":
        run.coverage = "partial"
        run.save(update_fields=["coverage"])
    elif case == "auth":
        run.health = {"status_code": 200, "auth_verified": False}
        run.save(update_fields=["health"])
    elif case == "scope":
        run.target_revision += 1
        run.save(update_fields=["target_revision"])
    elif case == "proof":
        run.profile.pop("binding_sha256")
        run.save(update_fields=["profile"])
    elif case == "image":
        run.profile["image"] = "untrusted:latest"
        run.save(update_fields=["profile"])
    elif case == "runner":
        runner.revoked_at = timezone.now()
        runner.save(update_fields=["revoked_at"])
    elif case == "report":
        run.report_sha256 = ""
        run.save(update_fields=["report_sha256"])
    elif case == "unknown":
        finding = Finding.objects.create(
            project=target.project,
            title="Unknown",
            rule_id="unknown",
            path="/",
            severity="high",
            fingerprint="b" * 64,
        )
        DastOccurrence.objects.create(
            run=run,
            finding=finding,
            template_id="unknown",
            endpoint="/",
            evidence={"severity": "unknown", "profile_sha256": gate.digest(run.profile)},
        )
    result = gate.evaluate(user, target.project_id, target.id)
    assert result.status == "error" and any(r["code"] == code for r in result.reasons)


def test_pending_expiry_new_scans_hold_and_auth_rotation_invalidate_pass(complete, monkeypatch):
    target, user, viewer, settings, runner = complete
    result = gate.evaluate(user, target.project_id, target.id)
    assert gate.metadata(result)["status"] == "pass"
    config = json.loads(settings.DAST_CONFIG_PATH.read_text())
    config["networks"]["fixture"]["auth"]["bearer"]["value"] = "rotated-auth-value"
    settings.DAST_CONFIG_PATH.write_text(json.dumps(config))
    assert gate.metadata(result)["status"] == "expired"
    assert gate.evaluate(user, target.project_id, target.id).status == "error"
    config["networks"]["fixture"]["auth"]["bearer"]["value"] = "synthetic-auth-token"
    settings.DAST_CONFIG_PATH.write_text(json.dumps(config))
    SecurityHold.objects.create(
        project=target.project,
        created_by=viewer,
        reason="Target investigation",
        expires_at=timezone.now() + timedelta(hours=1),
    )
    assert gate.metadata(result)["status"] == "fail"
    during = gate.evaluate(user, target.project_id, target.id)
    assert during.status == "fail" and any(r["code"] == "security_hold" for r in during.reasons)
    SecurityHold.objects.all().delete()
    # A more recent incomplete baseline invalidates the saved pass; an older green is not reused.
    old = DastRun.objects.get(target=target, scanner="nuclei")
    DastRun.objects.create(
        target=target,
        created_by=user,
        target_revision=target.revision,
        scanner="nuclei",
        profile=old.profile,
        idempotency_key="latest",
        request_sha256="e" * 64,
        status="queued",
    )
    assert (
        gate.metadata(result)["status"] == "expired"
        and gate.evaluate(user, target.project_id, target.id).status == "pending"
    )
    assert gate.verdict(result.inputs, result.policy.document) == (
        result.status,
        result.reasons,
        result.expires_at,
    )
    with monkeypatch.context() as patch:
        patch.setattr(gate.timezone, "now", lambda: result.expires_at + timedelta(seconds=1))
        assert gate.metadata(result)["status"] == "expired"


def test_target_scope_roles_csrf_and_audit_rollback(complete, settings, monkeypatch):
    from django.urls import path

    target, user, viewer, _, runner = complete
    global urlpatterns
    urlpatterns = [
        path("projects/<uuid:id>/targets/<uuid:target_id>/gate", gate.TargetGate.as_view())
    ]
    settings.ROOT_URLCONF = __name__
    settings.AUTH_MODE = "local"
    endpoint = f"/projects/{target.project_id}/targets/{target.id}/gate"
    assert client(viewer).get(endpoint).status_code == 200
    assert client(viewer).post(endpoint, {}, format="json").status_code == 403
    session = APIClient(enforce_csrf_checks=True)
    session.force_login(user)
    assert session.post(endpoint, {}, format="json").status_code == 403
    assert client(user).post(endpoint, {"policy": {}}, format="json").status_code == 400

    def unavailable(**kwargs):
        raise RuntimeError("audit unavailable")

    monkeypatch.setattr(AuditEvent.objects, "create", unavailable)
    with pytest.raises(RuntimeError, match="audit unavailable"):
        gate.evaluate(user, target.project_id, target.id)
    assert not DastGateEvaluation.objects.exists()


def test_auth_profile_use_revocation_invalidates_saved_pass(complete):
    target, user, viewer, settings, runner = complete
    result = gate.evaluate(user, target.project_id, target.id)
    assert result.status == "pass"
    Membership.objects.filter(project=target.project, user=user, role="security_analyst").delete()
    assert gate.metadata(result)["status"] == "expired"
    current = gate.evaluate(user, target.project_id, target.id)
    assert current.status == "error" and any(
        r["code"] == "runner_authority_changed" for r in current.reasons
    )
