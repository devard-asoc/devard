import json
from datetime import timedelta

import pytest
from core.dast_models import DastRun
from core.runner_models import RunnerIdentity
from django.core import signing
from django.utils import timezone
from rest_framework.test import APIClient

from tests.integration.test_dast import client
from tests.integration.test_dast import target as target
from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db(transaction=True)


def test_active_requires_binding_authorization_and_persists_unknown_rating(target, settings):
    run, user, approver, owner, prefix, tid = target
    client(approver).post(
        prefix + "/targets/" + str(tid) + "/approve",
        {"reason": "Approved isolated target"},
        format="json",
    )
    options = {"target_id": str(tid), "scanner": "nikto", "mode": "active"}
    assert (
        owner.post(
            prefix + "/runs", options, format="json", HTTP_IDEMPOTENCY_KEY="disabled"
        ).status_code
        == 400
    )
    config = json.loads(settings.DAST_CONFIG_PATH.read_text())
    config["networks"]["fixture"]["allowed_modes"] = ["active", "workflow"]
    config["networks"]["fixture"]["scanners"]["nikto"] = {
        "image": "fixture/zap@sha256:" + "a" * 64,
        "license_reviewed": True,
        "timeout_seconds": 1800,
    }
    settings.DAST_CONFIG_PATH.write_text(json.dumps(config))
    response = owner.post(prefix + "/runs", options, format="json", HTTP_IDEMPOTENCY_KEY="active")
    assert response.status_code == 201, response.data
    scan = DastRun.objects.get(pk=response.data["id"])
    runner = RunnerIdentity.objects.create(
        project=run.project,
        created_by=user,
        admission="approved", admitted_by=approver,
        name="Nikto worker",
        scanners=["nikto"],
        token_sha256="b" * 64,
    )
    scan.status = "running"
    scan.runner = runner
    scan.runner_revision = runner.revision
    scan.deadline = timezone.now() + timedelta(minutes=30)
    scan.save()
    token = signing.dumps(
        {
            "run": str(scan.id),
            "runner": str(runner.id),
            "revision": runner.revision,
            "target_revision": scan.target_revision,
        },
        salt="dast-attempt",
    )
    worker = APIClient()
    worker.credentials(HTTP_AUTHORIZATION="Bearer " + token)
    endpoint = "/api/v1/internal/dast/runs/" + str(scan.id) + "/complete"
    payload = {
        "status": "completed",
        "diagnostic_code": "",
        "results": [
            {
                "template_id": "nikto-1",
                "title": "Unrated web issue",
                "severity": "unknown",
                "endpoint": "http://appsec-target:8080/hidden",
                "method": "UNKNOWN",
            }
        ],
        "report_sha256": "c" * 64,
        "health": {
            "status_code": 200,
            "auth_verified": True,
            "active": {"rules": 7240, "forwarded": 20, "blocked": 0, "completed": True},
        },
    }
    payload["health"]["active"]["completed"] = False
    assert worker.post(endpoint, payload, format="json").status_code == 400
    payload["health"]["active"]["completed"] = True
    payload["results"][0]["endpoint"] = "http://outside.invalid/hidden"
    assert worker.post(endpoint, payload, format="json").status_code == 400
    payload["results"][0]["endpoint"] = "http://appsec-target:8080/hidden"
    payload["health"]["active"]["blocked_reasons"] = {"private-token": 1}
    assert worker.post(endpoint, payload, format="json").status_code == 400
    payload["health"]["active"]["blocked_reasons"] = {"request_scope": 1}
    assert worker.post(endpoint, payload, format="json").status_code == 400
    payload["health"]["active"]["blocked_reasons"] = {}
    response = worker.post(endpoint, payload, format="json")
    assert response.status_code == 200, response.data
    assert run.project.finding_set.get(rule_id="nikto-1").severity == "unknown"
    assert DastRun.objects.get(pk=scan.id).coverage == "complete"
