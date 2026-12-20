"""Pool authorization, scheduling, draining and independent DAST approval."""

import copy

import pytest
from core.environment_models import Environment, EnvironmentOperation
from core.models import Group, Project
from core.runner_identities import digest
from core.runner_models import RunnerIdentity, RunnerPool
from core.runner_pools import available, project_ids
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from tests.integration.test_dast import client
from tests.integration.test_environments import check_body
from tests.integration.test_environments import job as job
from tests.integration.test_environments import setup as setup
from tests.integration.test_environments import target as target

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def admin():
    return get_user_model().objects.create_user(username="pool-admin", is_superuser=True)


def pool_for(s, admin, *, templates=(), scope="projects"):
    p = RunnerPool.objects.create(
        name="QA pool",
        network_zone="QA",
        created_by=admin,
        scanners=["zap", "nuclei", "semgrep"],
        scope=scope,
    )
    p.projects.add(s["run"].project)
    p.templates.set(templates)
    return p


def worker(pool, admin, project, name="pool-worker"):
    raw = "asoc_runner_" + ("x" if name == "pool-worker" else "y") * 43
    r = RunnerIdentity.objects.create(
        pool=pool,
        project=project,
        created_by=admin,
        admission="approved",
        admitted_by=get_user_model().objects.get_or_create(
            username="independent-reviewer", defaults={"is_superuser": True}
        )[0],
        name=name,
        scanners=pool.scanners,
        token_sha256=digest(raw),
    )
    c = APIClient()
    c.credentials(HTTP_AUTHORIZATION="Bearer " + raw)
    return r, c


def existing(s):
    data = copy.deepcopy(s["template"])
    data["mode"] = "existing"
    data["configuration"].update(allowed_cidrs=["10.42.0.0/16"], allowed_images=[])
    result = s["owner"].post(s["ep"] + "/templates", data, format="json")
    assert result.status_code == 201, result.data
    return result.data["id"]


def request(s):
    base = f"/api/v1/projects/{s['run'].project_id}/environment-requests"
    response = s["owner"].post(
        base,
        {
            "name": "QA",
            "origin": "http://staging.corp.internal:8080",
            "ownership": "Our QA application",
            "allowed_modes": ["baseline", "healthcheck"],
        },
        format="json",
    )
    assert response.status_code == 201, response.data
    return base + "/" + response.data["id"] + "/decision"


def test_shared_pool_creation_removed(setup, admin):
    for actor in (setup["owner"], client(admin)):
        assert actor.post("/api/v1/admin/runner-pools", {}, format="json").status_code == 405
    assert client(admin).get("/api/v1/admin/runner-pools").status_code == 200


def test_approval_with_empty_pool_and_later_worker_connection(setup, admin):
    s = setup
    policy = existing(s)
    pool = pool_for(s, admin, templates=[policy])
    endpoint = request(s)
    decision = {
        "action": "assign",
        "revision": 1,
        "reason": "Ownership checked",
        "pool_id": str(pool.id),
        "template_id": policy,
    }
    result = client(s["approver"]).post(endpoint, decision, format="json")
    assert result.status_code == 200, result.data
    eid = result.data["environment_id"]
    env = Environment.objects.get(pk=eid)
    assert env.runner is None and env.pool_id == pool.id
    response = s["owner"].post(
        s["ep"] + "/" + eid + "/operations", {"kind": "check"}, format="json"
    )
    assert response.status_code == 201, response.data
    assert EnvironmentOperation.objects.get(pk=response.data["id"]).runner is None
    r, w = worker(pool, admin, s["run"].project)
    op = w.post(
        "/api/v1/internal/environments/lease",
        {"capabilities": ["env_onboarding_v1", "environment_gateway_v1"]},
        format="json",
    )
    assert op.status_code == 200, op.data
    assert EnvironmentOperation.objects.get(pk=response.data["id"]).runner_id == r.id
    assert not available(r)
    # Pausing drains, rather than invalidating an already issued capability.
    changed = client(admin).post(
        f"/api/v1/admin/runners/{r.id}/settings",
        {"paused": True, "reason": "Maintenance after completion"},
        format="json",
    )
    assert changed.status_code == 200, changed.data
    callback = APIClient()
    callback.credentials(HTTP_AUTHORIZATION="Bearer " + op.data["capability"])
    body = check_body({**s, "id": eid})
    body["binding"]["connection"] = {
        "mode": "existing",
        "gateway_host": "appsec-target",
        "gateway_port": 8080,
        "allowed_cidrs": ["10.42.0.0/16"],
    }
    body["binding"]["gateway_egress_network"] = "appsec-env-egress-" + eid.replace("-", "")
    done = callback.post(
        "/api/v1/internal/environments/operations/" + op.data["operation_id"] + "/complete",
        body,
        format="json",
    )
    assert done.status_code == 200, done.data
    from core.environments import is_ready

    env.refresh_from_db()
    assert is_ready(env.target)
    # Another eligible pool worker can execute DAST; local gateway preparation is in lease.
    anchor = Project.objects.create(organization=s["run"].project.organization, name="DAST anchor")
    pool.projects.add(anchor)
    r2, w2 = worker(pool, admin, anchor, name="second")
    from core.dast import queue_run

    scan, _ = queue_run(
        s["user"],
        s["run"].project_id,
        {"target_id": env.target_id, "scanner": "zap", "mode": "baseline"},
        "pool-test",
    )
    leased = w2.post(
        "/api/v1/internal/dast/lease",
        {"scanners": ["zap"], "capabilities": ["environment_gateway_v1"]},
        format="json",
    )
    assert leased.status_code == 204  # Even historical shared pools cannot cross project scope.
    r2.project = s["run"].project
    r2.save(update_fields=["project"])
    leased = w2.post("/api/v1/internal/dast/lease", {"scanners":["zap"], "capabilities":["environment_gateway_v1"]}, format="json")
    assert leased.status_code == 200, leased.data
    assert leased.data["run_id"] == str(scan.id)
    assert leased.data["pool_provision"]["target_id"] == eid
    assert leased.data["pool_provision"]["template"]["allowed_cidrs"] == ["10.42.0.0/16"]
    scan.refresh_from_db()
    from core.dast_gates import runner_current
    assert runner_current(scan)


def test_pool_cannot_use_other_policy_or_project(setup, admin):
    s = setup
    policy = existing(s)
    pool = pool_for(s, admin)
    response = client(s["approver"]).post(
        request(s),
        {
            "action": "assign",
            "revision": 1,
            "reason": "Reviewed",
            "pool_id": str(pool.id),
            "template_id": policy,
        },
        format="json",
    )
    assert response.status_code == 400
    assert not Environment.objects.filter(pool=pool).exists()
    other = Project.objects.create(organization=s["run"].project.organization, name="Other")
    pool.templates.add(policy)
    pool.projects.set([other])
    response = client(s["approver"]).post(
        request(s),
        {
            "action": "assign",
            "revision": 1,
            "reason": "Reviewed",
            "pool_id": str(pool.id),
            "template_id": policy,
        },
        format="json",
    )
    assert response.status_code == 400


def test_group_and_instance_include_future_projects(setup, admin):
    s = setup
    root = Group.objects.create(organization=s["run"].project.organization, name="Team")
    child = Group.objects.create(
        organization=s["run"].project.organization, name="Child", parent=root
    )
    pool = pool_for(s, admin, scope="group")
    pool.group = root
    pool.save()
    p = Project.objects.create(
        organization=s["run"].project.organization, name="Future", group=child
    )
    assert p.id in project_ids(pool) and s["run"].project_id not in project_ids(pool)
    pool.scope = "instance"
    pool.save()
    assert s["run"].project_id in project_ids(pool)


def test_shared_pool_registration_removed(setup, admin):
    pool = pool_for(setup, admin)
    ep = f"/api/v1/projects/{setup['run'].project_id}/runner-enrollments"
    data = {"name":"worker", "scanners":["zap"], "pool_id":str(pool.id)}
    for actor in (setup["owner"], client(admin)):
        assert actor.post(ep, data, format="json").status_code == 400


def test_static_cross_project_scope_and_capacity(setup, admin):
    s = setup
    anchor = Project.objects.create(
        organization=s["run"].project.organization, name="Registration anchor"
    )
    pool = pool_for(s, admin)
    pool.projects.add(anchor)
    r, w = worker(pool, admin, anchor)
    # Fixture's first legacy attempt is closed to leave a new queued job.
    from core.models import JobAttempt

    JobAttempt.objects.filter(job__run=s["run"]).update(status="failed")
    s["run"].jobs.update(status="queued", max_attempts=2)
    s["run"].status = "queued"
    s["run"].save()
    body = {"runner_id": "ignored", "scanners": ["semgrep"]}
    pool.projects.remove(s["run"].project)
    assert w.post("/api/v1/internal/runner/lease", body, format="json").status_code == 204
    pool.projects.add(s["run"].project)
    leased = w.post("/api/v1/internal/runner/lease", body, format="json")
    assert leased.status_code == 204
    r.project = s["run"].project
    r.save(update_fields=["project"])
    leased = w.post("/api/v1/internal/runner/lease", body, format="json")
    assert leased.status_code == 200, leased.data
    assert leased.data["run_id"] == str(s["run"].id)
    assert not available(r)
    assert w.post("/api/v1/internal/runner/lease", body, format="json").status_code == 204
    callback = APIClient()
    callback.credentials(HTTP_AUTHORIZATION="Bearer " + leased.data["capability"])
    # An admitted identity can read artifacts only after registration in the matching project.
    assert (
        callback.get(
            "/api/v1/internal/runner/attempts/" + leased.data["attempt_id"] + "/input"
        ).status_code
        == 200
    )


def test_codeql_pool_honors_pause_and_prevents_legacy_bypass(setup, admin, settings, monkeypatch):
    from core import codeql_ci
    from core.runner_models import RunnerAttemptBinding

    from tests.integration.test_codeql_ci import sarif

    s = setup
    settings.CODEQL_CI_PROJECTS = {str(s["run"].project_id)}
    pool = pool_for(s, admin)
    pool.scanners = ["codeql"]
    pool.paused = True
    pool.save()
    raw = "asoc_runner_" + "c" * 43
    r = RunnerIdentity.objects.create(
        project=s["run"].project,
        pool=pool,
        created_by=admin,
        admission="approved", admitted_by=admin,
        name="CodeQL worker",
        scanners=["codeql"],
        token_sha256=digest(raw),
    )
    queued = codeql_ci.enqueue(s["run"], temporal=False)
    monkeypatch.setattr(codeql_ci, "scan", lambda *args: sarif())
    assert not codeql_ci.process_next(None, None)
    assert not codeql_ci.process_next(None, None, runner_token=raw)
    queued.refresh_from_db()
    assert queued.status == "queued"
    pool.paused = False
    pool.save()
    assert codeql_ci.process_next(None, None, runner_token=raw)
    queued.refresh_from_db()
    assert queued.status == "succeeded"
    assert RunnerAttemptBinding.objects.get(attempt__job=queued).runner_id == r.id
