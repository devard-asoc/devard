import json

import pytest
from core.dast_models import DastBatch, DastRun
from rest_framework.test import APIClient

from tests.integration.test_dast import client
from tests.integration.test_dast import target as target
from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def batch_target(target, settings):
    run, user, approver, owner, prefix, tid = target
    cfg = json.loads(settings.DAST_CONFIG_PATH.read_text())
    cfg["networks"]["fixture"]["scanners"]["zap"] = cfg["networks"]["fixture"]["scanners"]["nuclei"]
    settings.DAST_CONFIG_PATH.write_text(json.dumps(cfg))
    assert (
        client(approver)
        .post(
            prefix + "/targets/" + str(tid) + "/approve", {"reason": "Owned fixture"}, format="json"
        )
        .status_code
        == 200
    )
    identity = owner.post(
        f"/api/v1/projects/{run.project_id}/runners",
        {"name": "batch-worker", "scanners": ["zap", "nuclei"]},
        format="json",
    )
    assert identity.status_code == 201
    assert identity.data["runner"]["admission"] == "pending"
    decision = client(approver).post(
        f"/api/v1/projects/{run.project_id}/runners/{identity.data['runner']['id']}/admission",
        {"action": "approve", "reason": "Independent review of the fixture worker"},
        format="json",
    )
    assert decision.status_code == 200, decision.data
    worker = APIClient()
    worker.credentials(HTTP_AUTHORIZATION="Bearer " + identity.data["token"])
    return owner, prefix, tid, worker


def test_atomic_batch_idempotency_sequential_leases_and_cancel(batch_target):
    owner, prefix, tid, worker = batch_target
    payload = {
        "target_id": str(tid),
        "checks": [
            {"scanner": "zap", "mode": "baseline"},
            {"scanner": "nuclei", "mode": "baseline"},
        ],
    }
    result = owner.post(prefix + "/batches", payload, format="json", HTTP_IDEMPOTENCY_KEY="batch-1")
    assert result.status_code == 201, result.data
    rows = result.json()["results"]
    assert len(rows) == 2
    assert (
        owner.post(
            prefix + "/batches", payload, format="json", HTTP_IDEMPOTENCY_KEY="batch-1"
        ).status_code
        == 200
    )
    assert DastRun.objects.count() == 2 and DastBatch.objects.count() == 1
    assert (
        owner.post(
            prefix + "/batches",
            {**payload, "checks": payload["checks"][:1]},
            format="json",
            HTTP_IDEMPOTENCY_KEY="batch-1",
        ).status_code
        == 409
    )
    body = {"scanners": ["zap", "nuclei"]}
    first = worker.post("/api/v1/internal/dast/lease", body, format="json")
    assert first.status_code == 200, first.data
    assert first.data["run_id"] == rows[0]["id"]
    assert worker.post("/api/v1/internal/dast/lease", body, format="json").status_code == 204
    owner.post(prefix + "/runs/" + rows[0]["id"] + "/cancel", {}, format="json")
    second = worker.post("/api/v1/internal/dast/lease", body, format="json")
    assert second.status_code == 200 and second.data["run_id"] == rows[1]["id"]
    cancelled = owner.post(prefix + "/batches/" + result.data["id"] + "/cancel", {}, format="json")
    assert cancelled.status_code == 200
    assert set(DastRun.objects.values_list("status", flat=True)) == {"cancelled"}


def test_bad_member_rolls_back_entire_batch(batch_target):
    owner, prefix, tid, _ = batch_target
    result = owner.post(
        prefix + "/batches",
        {
            "target_id": str(tid),
            "checks": [{"scanner": "zap"}, {"scanner": "nikto", "mode": "baseline"}],
        },
        format="json",
        HTTP_IDEMPOTENCY_KEY="invalid",
    )
    assert result.status_code == 400
    assert not DastRun.objects.exists() and not DastBatch.objects.exists()


def test_individual_start_cannot_interleave_batch(batch_target):
    owner, prefix, tid, _ = batch_target
    result = owner.post(
        prefix + "/batches",
        {"target_id": str(tid), "checks": [{"scanner": "zap"}, {"scanner": "nuclei"}]},
        format="json",
        HTTP_IDEMPOTENCY_KEY="batch",
    )
    assert result.status_code == 201
    assert (
        owner.post(
            prefix + "/runs",
            {"target_id": str(tid), "scanner": "zap"},
            format="json",
            HTTP_IDEMPOTENCY_KEY="outside",
        ).status_code
        == 409
    )


def test_equal_timestamps_preserve_batch_order(batch_target):
    from django.utils import timezone

    owner, prefix, tid, worker = batch_target
    result = owner.post(
        prefix + "/batches",
        {"target_id": str(tid), "checks": [{"scanner": "zap"}, {"scanner": "nuclei"}]},
        format="json",
        HTTP_IDEMPOTENCY_KEY="same-clock",
    )
    assert result.status_code == 201
    DastRun.objects.update(created_at=timezone.now())
    leased = worker.post(
        "/api/v1/internal/dast/lease", {"scanners": ["zap", "nuclei"]}, format="json"
    )
    assert leased.status_code == 200
    assert leased.data["run_id"] == result.json()["results"][0]["id"]
