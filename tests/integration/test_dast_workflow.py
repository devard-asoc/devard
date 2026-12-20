import copy
import json
from datetime import timedelta
from pathlib import Path

import pytest
from core.dast_models import DastRun, DastTarget
from core.models import Membership
from core.postman import convert
from core.runner_models import RunnerIdentity
from django.core import signing
from django.utils import timezone
from rest_framework.test import APIClient

from services.dast.operations import compile_operations
from tests.integration.test_dast import client
from tests.integration.test_dast import target as target
from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db(transaction=True)
SPEC = json.loads(Path("tests/fixtures/dast/stateful-orders.json").read_text())


def test_workflow_edit_revision_approval_and_concurrent_runs(target):
    run, user, approver, owner, prefix, tid = target
    a = client(approver)
    endpoint = prefix + "/targets/" + str(tid) + "/workflow"
    assert a.get(endpoint).status_code == 403
    assert owner.get(endpoint).status_code == 200
    a.post(prefix + "/targets/" + str(tid) + "/approve", {"reason": "Approved"}, format="json")
    payload = {"revision": 1, "openapi": SPEC, "reason": "Stateful workflow with cleanup"}
    reply = owner.put(endpoint, payload, format="json")
    assert reply.status_code == 200, reply.data
    target = DastTarget.objects.get(pk=tid)
    assert target.approved_by_id is None and target.revision == 2
    assert target.workflow_history[0]["reason"] == payload["reason"]
    assert owner.put(endpoint, payload, format="json").status_code == 409
    assert (
        a.post(
            prefix + "/targets/" + str(tid) + "/approve", {"reason": "Reviewed v2"}, format="json"
        ).status_code
        == 200
    )
    config = json.loads(
        Path(__import__("django.conf", fromlist=["settings"]).settings.DAST_CONFIG_PATH).read_text()
    )
    config["networks"]["fixture"]["allowed_modes"] = ["workflow"]
    config["networks"]["fixture"]["scanners"]["zap"] = {
        "image": "fixture/zap@sha256:" + "a" * 64,
        "license_reviewed": True,
    }
    from django.conf import settings

    settings.DAST_CONFIG_PATH.write_text(json.dumps(config))
    scan = owner.post(
        prefix + "/runs",
        {"target_id": str(tid), "scanner": "zap", "mode": "workflow"},
        format="json",
        HTTP_IDEMPOTENCY_KEY="workflow",
    )
    assert scan.status_code == 201, scan.data
    payload["revision"] = 2
    assert owner.put(endpoint, payload, format="json").status_code == 409
    DastRun.objects.filter(pk=scan.data["id"]).update(status="cancelled")
    # An editor distinct from the original creator also cannot approve their own revision.
    Membership.objects.create(project=run.project, user=approver, role="maintainer")
    assert a.put(endpoint, payload, format="json").status_code == 200
    assert (
        a.post(
            prefix + "/targets/" + str(tid) + "/approve", {"reason": "Self approval"}, format="json"
        ).status_code
        == 403
    )
    invalid = copy.deepcopy(payload)
    invalid["revision"] = 3
    invalid["openapi"]["x-asoc-workflow"]["steps"][1]["path"] = "//outside.test"
    assert owner.put(endpoint, invalid, format="json").status_code == 400


def test_workflow_report_expected_404_failed_assertion_and_redaction(target, settings):
    run, user, approver, owner, prefix, tid = target
    t = DastTarget.objects.get(pk=tid)
    t.openapi = SPEC
    t.save()
    config = json.loads(settings.DAST_CONFIG_PATH.read_text())
    b = config["networks"]["fixture"]
    b["allowed_modes"] = ["workflow"]
    b["scanners"]["zap"] = {"image": "fixture/zap@sha256:" + "a" * 64, "license_reviewed": True}
    settings.DAST_CONFIG_PATH.write_text(json.dumps(config))
    client(approver).post(
        prefix + "/targets/" + str(tid) + "/approve",
        {"reason": "Independent review"},
        format="json",
    )
    reply = owner.post(
        prefix + "/runs",
        {"target_id": str(tid), "scanner": "zap", "mode": "workflow"},
        format="json",
        HTTP_IDEMPOTENCY_KEY="stateful",
    )
    assert reply.status_code == 201, reply.data
    scan = DastRun.objects.get(pk=reply.data["id"])
    from core.runner_identities import digest

    raw_token = "asoc_runner_" + "x" * 43
    runner = RunnerIdentity.objects.create(
        project=run.project,
        created_by=user,
        admission="approved", admitted_by=approver,
        name="workflow worker",
        scanners=["zap"],
        token_sha256=digest(raw_token),
    )
    worker = APIClient()
    worker.credentials(HTTP_AUTHORIZATION="Bearer " + raw_token)
    lease_endpoint = "/api/v1/internal/dast/lease"
    assert worker.post(lease_endpoint, {"scanners": ["zap"]}, format="json").status_code == 204
    accepted = worker.post(
        lease_endpoint,
        {"scanners": ["zap"], "capabilities": ["stateful_workflow_v1"]},
        format="json",
    )
    assert accepted.status_code == 200, accepted.data
    assert str(accepted.data["run_id"]) == str(scan.id)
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
    ops, _ = compile_operations(SPEC)
    evidence = [
        {
            "path": op["path"],
            "method": op["method"],
            "status": status,
            "outcome": "passed",
            "diagnostic": "",
            "assertions": [
                {"index": i, "passed": True}
                for i, _ in enumerate(op["workflow"].get("assertions", []))
            ],
            "extracted": list(op["workflow"].get("extract", {})),
        }
        for op, status in zip(ops, [201, 200, 200, 204, 404])
    ]
    body = {
        "status": "completed",
        "diagnostic_code": "",
        "results": [],
        "report_sha256": "c" * 64,
        "health": {"status_code": 200, "auth_verified": True, "workflow": evidence},
    }
    endpoint = "/api/v1/internal/dast/runs/" + str(scan.id) + "/complete"
    evidence[1]["assertions"][0]["passed"] = False
    assert worker.post(endpoint, body, format="json").status_code == 400
    evidence[1]["assertions"][0]["passed"] = True
    evidence[1]["response_body"] = "secret"
    assert worker.post(endpoint, body, format="json").status_code == 400
    del evidence[1]["response_body"]
    result = worker.post(endpoint, body, format="json")
    assert result.status_code == 200, result.data
    scan.refresh_from_db()
    assert scan.coverage == "complete"


def test_postman_dynamic_path_and_response_binding():
    collection = {
        "info": {"schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "variable": [{"key": "baseUrl", "value": "http://appsec-target:8080"}],
        "item": [
            {
                "name": "Create",
                "request": {
                    "method": "POST",
                    "url": "{{baseUrl}}/orders",
                    "body": {
                        "mode": "raw",
                        "raw": '{"name":"demo"}',
                        "options": {"raw": {"language": "json"}},
                    },
                },
                "x-asoc-extract": {"id": {"source": "json", "pointer": "/id"}},
            },
            {"name": "Read", "request": {"method": "GET", "url": "{{baseUrl}}/orders/{{id}}"}},
        ],
    }
    spec = convert(collection, {}, "http://appsec-target:8080")
    ops, skipped = compile_operations(spec)
    assert not skipped and len(ops) == 2
    assert ops[0]["workflow"]["extract"]["id"]["pointer"] == "/id"
    assert ops[1]["path"] == "/orders/{{id}}"
    assert "/orders/{id}" in spec["paths"]
