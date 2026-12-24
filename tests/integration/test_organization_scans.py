"""Organization-wide scheduling against in-memory GitLab metadata and synthetic ZIPs."""

import json
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier
from urllib.parse import parse_qs, unquote

import pytest
from core import gitlab, sonar_execution
from core.models import (
    CICheck,
    DastRun,
    Group,
    GroupMembership,
    Membership,
    Organization,
    OrganizationMembership,
    OrganizationScanBatch,
    OrganizationScanProject,
    Project,
    RepositoryConnection,
    ScanRun,
    SourceImport,
)
from core.organization_scans import discover_one
from core.tracker_models import SonarSubmission
from django.db import connections
from django.utils import timezone

from services.fetcher import __main__ as worker
from tests.integration.test_owner_gitlab import BRANCH, HEAD, ORIGIN, SCANNERS, TOKEN
from tests.integration.test_owner_gitlab import source as source
from tests.integration.test_owner_static import install_profiles
from tests.integration.test_repositories import api

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def bulk(source, settings, monkeypatch):
    """Keep real discovery, branch filtering, import, storage and scanner admission."""
    source.org = source.project.organization
    source.url = f"/api/v1/organizations/{source.org.pk}/static-scans"
    source.client = api(source.actor)
    source.refs = {14: ["main"]}
    source.pages = []
    source.errors = {}
    source.missing = set()

    def get(binding, path, *, not_found_code="remote_access_denied", page_headers=None):
        remote = binding["project_id"]
        names = source.refs[remote]
        source.calls.append((remote, path))
        route, _, query = path.partition("?")
        if route == "/repository/branches":
            params = parse_qs(query)
            assert params["per_page"] == ["100"]
            page = int(params["page"][0])
            source.pages.append((remote, page))
            if (remote, page) in source.errors:
                raise source.errors[remote, page]
            return [
                {"name": name, "default": name == "main"}
                for name in names[(page - 1) * 100 : page * 100]
            ]
        if route.startswith("/repository/branches/"):
            ref = unquote(route.removeprefix("/repository/branches/"))
            assert ref in names and gitlab.allowed_ref(ref, binding["allowed_refs"])
            if (remote, ref) in source.missing:
                raise gitlab.FetchError(not_found_code)
            # Distinct branches and projects intentionally share a commit.
            return {"name": ref, "commit": {"id": HEAD}}
        if route == "":
            return {
                **source.remote,
                "id": remote,
                "path_with_namespace": "team/app" if remote == 14 else f"team/app-{remote}",
                "empty_repo": not names,
            }
        if route == "/languages":
            return {"Python": 100.0}
        pytest.fail(f"Unexpected GitLab request: {path}")

    def export(root, binding, path, sha, check, *, review_ref=None):
        check()
        assert sha == HEAD and review_ref is None
        source.exports.append(binding["project_id"])
        archive = root / "source.zip"
        with zipfile.ZipFile(archive, "w") as output:
            output.writestr("main.py", "print(1)\n")
            output.writestr("requirements.txt", "demo==1.0.0\n")
            output.writestr("Dockerfile", "FROM scratch\n")
        return archive, "5" * 40

    def add_project(name, *, role="developer", group=None, org=None, refs=None):
        project = Project.objects.create(name=name, organization=org or source.org, group=group)
        if role:
            Membership.objects.create(project=project, user=source.actor, role=role)
        if refs is not None:
            remote = max(source.refs) + 1
            source.refs[remote] = refs
            config = json.loads(settings.GITLAB_CONFIG_PATH.read_text())
            key = f"scoped-{remote}"
            credential = {
                **config["credentials"]["scoped"],
                "platform_project_id": str(project.pk),
                "project_id": remote,
            }
            config["credentials"][key] = credential
            settings.GITLAB_CONFIG_PATH.write_text(json.dumps(config))
            RepositoryConnection.objects.create(
                project=project,
                secret_ref=key,
                instance_id=credential["instance_id"],
                remote_project_id=remote,
                repository_path=f"team/app-{remote}",
                web_url=f"{ORIGIN}/team/app-{remote}",
                default_branch="main",
                verified_at=timezone.now(),
                allowed_refs=credential["allowed_refs"],
            )
        return project

    monkeypatch.setattr(gitlab, "get", get)
    monkeypatch.setattr(worker, "export", export)
    source.add_project = add_project
    return source


def post(bulk, key="one-click", **payload):
    return bulk.client.post(bulk.url, payload, format="json", HTTP_IDEMPOTENCY_KEY=key)


def start(bulk, key="one-click"):
    response = post(bulk, key)
    assert response.status_code == 202, response.data
    return response.json()["batch"]


def report(bulk, **query):
    response = bulk.client.get(bulk.url, query)
    assert response.status_code == 200, response.data
    assert TOKEN not in response.content.decode()
    return response.json()["batch"]


def drain():
    for _ in range(40):
        if not worker.process_one():
            return
    pytest.fail("Fetcher did not drain")


def test_organization_list_flags_only_current_ownership(bulk):
    other = Organization.objects.create(name="Other")
    OrganizationMembership.objects.create(organization=other, user=bulk.actor, role="member")

    def permissions():
        response = bulk.client.get("/api/v1/organizations")
        assert response.status_code == 200
        return {r["id"]: r["can_run_all_static"] for r in response.json()["results"]}

    assert permissions() == {str(bulk.org.pk): True, str(other.pk): False}
    bulk.owner.delete()
    assert permissions() == {str(bulk.org.pk): False, str(other.pk): False}


@pytest.mark.parametrize("privilege", ["member", "other_owner", "superuser"])
def test_project_owner_cannot_run_or_read_without_organization_ownership(bulk, privilege):
    bulk.owner.delete()
    Membership.objects.create(project=bulk.project, user=bulk.actor, role="owner")
    if privilege == "superuser":
        bulk.actor.is_superuser = True
        bulk.actor.save(update_fields=["is_superuser"])
    else:
        org = bulk.org if privilege == "member" else Organization.objects.create(name="Other")
        role = "member" if privilege == "member" else "owner"
        OrganizationMembership.objects.create(organization=org, user=bulk.actor, role=role)
    assert post(bulk).status_code == 403
    assert bulk.client.get(bulk.url).status_code == 403
    assert not OrganizationScanBatch.objects.exists() and not bulk.calls


def test_batch_requires_a_key_and_disallows_scope_overrides(bulk):
    assert bulk.client.post(bulk.url, {}, format="json").status_code == 400
    assert post(bulk, project_id=str(bulk.project.pk), ref="private").status_code == 400
    assert not OrganizationScanBatch.objects.exists() and not bulk.calls


def test_concurrent_tabs_with_different_keys_create_one_batch_and_one_run(bulk):
    ready = Barrier(2, timeout=5)

    def submit(key):
        try:
            client = api(bulk.actor)
            ready.wait()
            response = client.post(bulk.url, {}, format="json", HTTP_IDEMPOTENCY_KEY=key)
            assert response.status_code == 202, response.data
            return response.json()["batch"]["id"]
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.map(submit, ["tab-a", "tab-b"])
    assert first == second == str(OrganizationScanBatch.objects.get().pk)
    assert OrganizationScanProject.objects.count() == 1 and not bulk.calls
    drain()
    assert bulk.pages == [(14, 1)] and bulk.exports == [14]
    assert SourceImport.objects.get().run == ScanRun.objects.get()


@pytest.mark.parametrize("late_error", [False, True])
def test_expired_discovery_lease_cannot_overwrite_reclaimed_cursor(bulk, monkeypatch, late_error):
    bulk.refs[14] = ["main", *(f"private/{i}" for i in range(499)), BRANCH]
    start(bulk)
    choices = gitlab.branch_choices
    claims = []

    def stalled_listing(binding, page):
        # The second worker must wait for expiry, then checkpoint a nonterminal page.
        monkeypatch.setattr(gitlab, "branch_choices", choices)
        claims.append(discover_one())
        OrganizationScanProject.objects.update(lease_until=timezone.now() - timedelta(seconds=1))
        claims.append(discover_one())
        if late_error:
            raise gitlab.FetchError("remote_unavailable")
        return {"branches": ["release/stale"], "next_page": None}

    monkeypatch.setattr(gitlab, "branch_choices", stalled_listing)
    assert discover_one()
    assert claims == [False, True]
    current = OrganizationScanProject.objects.get()
    assert current.status == "pending" and current.page == 6 and current.lease_until is None
    assert not current.diagnostic_code and current.imports.get().ref == "main"
    drain()
    assert bulk.pages == [(14, page) for page in range(1, 7)]
    assert sorted(current.imports.values_list("ref", flat=True)) == ["main", BRANCH]
    assert bulk.exports == [14, 14]


def test_all_visible_projects_and_all_pages_once_even_if_no_allowed_refs_on_first_pages(bulk):
    hidden = [f"private/{i}" for i in range(500)]
    bulk.refs[14] = [
        "main",
        "main",
        BRANCH,
        *hidden[:497],
        BRANCH,
        "release/next",
        "release/bad..name",
    ]
    group = Group.objects.create(organization=bulk.org, name="Team")
    GroupMembership.objects.create(group=group, user=bulk.actor, role="developer")
    other = bulk.add_project("B", role=None, group=group, refs=[*hidden, "main", BRANCH])
    bulk.add_project("Hidden", role=None, refs=["main"])
    foreign = Organization.objects.create(name="Other")
    OrganizationMembership.objects.create(user=bulk.actor, organization=foreign, role="owner")
    bulk.add_project("Foreign", org=foreign, refs=["main"])

    assert report(bulk) is None
    batch = start(bulk)
    assert batch["organization_id"] == str(bulk.org.pk) and batch["status"] == "running"
    assert batch["projects"] == batch["pending_projects"] == 2
    assert start(bulk)["id"] == start(bulk, "another-tab")["id"] == batch["id"]
    assert OrganizationScanBatch.objects.count() == 1
    assert not SourceImport.objects.exists() and not bulk.calls
    drain()

    expected = {(bulk.project.pk, ref) for ref in ("main", BRANCH, "release/next")}
    expected.update({(other.pk, "main"), (other.pk, BRANCH)})
    assert sorted(bulk.pages) == [(remote, page) for remote in (14, 15) for page in range(1, 7)]
    assert sorted(bulk.exports) == [14, 14, 14, 15, 15]
    rows = list(SourceImport.objects.select_related("batch_project", "run__snapshot"))
    assert len(rows) == ScanRun.objects.count() == len(expected)
    assert {(row.project_id, row.ref) for row in rows} == expected
    for row in rows:
        assert row.status == "completed", row.diagnostic_code
        assert row.all_static and row.created_by_id == bulk.actor.pk and row.commit_sha == HEAD
        assert str(row.batch_project.batch_id) == batch["id"]
        assert row.project_id == row.batch_project.project_id == row.run.project_id
        assert row.run.snapshot.origin["ref"] == row.ref
        decisions = {p["scanner"]: p["status"] for p in row.run.profile["static_plan"]}
        assert decisions == {**dict.fromkeys(SCANNERS, "not_configured"), "semgrep": "scheduled"}
    assert not CICheck.objects.exists() and not DastRun.objects.exists()
    running = report(bulk)
    assert running["branches"] == 5 and running["status"] == "running"
    assert running["limited_projects"] == 2
    assert running["pending_projects"] == running["finished_branches"] == 0
    assert {r["run_id"] for r in running["results"]} == {str(row.run_id) for row in rows}
    ScanRun.objects.update(status="completed", coverage="complete", finished_at=timezone.now())
    done = report(bulk)
    assert done["status"] == "partial" and done["finished_branches"] == 5
    assert {r["diagnostic_code"] for r in done["results"]} == {"incomplete_static_plan"}
    assert start(bulk)["id"] == batch["id"] and not worker.process_one()
    assert start(bulk, "rerun")["id"] != batch["id"]


def test_project_skips_and_listing_failures_do_not_block_other_branches(bulk):
    bulk.refs[14].append(BRANCH)
    bulk.missing.add((14, BRANCH))
    bulk.add_project("Unlinked")
    bulk.add_project("Viewer", role="viewer", refs=["main"])
    bulk.add_project("Restricted", refs=["private"])
    bulk.add_project("Empty", refs=[])
    bulk.add_project("Offline", refs=["main"])
    bulk.add_project("Unexpected", refs=["main"])
    bulk.errors[18, 1] = gitlab.FetchError("remote_unavailable")
    bulk.errors[19, 1] = RuntimeError(TOKEN)
    start(bulk)
    drain()
    result = report(bulk)
    assert result["projects"] == 7 and result["skipped_projects"] == 4
    assert result["limited_projects"] == 1
    assert result["failed_projects"] == 2 and result["pending_projects"] == 0
    assert result["branches"] == 2 and result["finished_branches"] == result["failed_branches"] == 1
    assert {r["project_name"]: r["diagnostic_code"] for r in result["results"] if not r["ref"]} == {
        "Unlinked": "no_repository",
        "Viewer": "scan_not_allowed",
        "Restricted": "no_allowed_branches",
        "Empty": "empty_repository",
        "Offline": "remote_unavailable",
        "Unexpected": "branch_listing_failed",
    }
    missing = next(r for r in result["results"] if r["ref"] == BRANCH)
    assert missing["diagnostic_code"] == "ref_not_found" and missing["run_id"] is None
    assert not any(remote == 15 for remote, _ in bulk.calls)
    assert bulk.exports == [14] and ScanRun.objects.get().snapshot.origin["ref"] == "main"


@pytest.mark.parametrize("phase", ["queued", "listing", "import"])
def test_revocation_fences_queued_and_in_flight_work(bulk, phase, monkeypatch):
    start(bulk)
    if phase == "listing":
        choices = gitlab.branch_choices

        def revoke(*args):
            result = choices(*args)
            bulk.owner.delete()
            return result

        monkeypatch.setattr(gitlab, "branch_choices", revoke)
    else:
        if phase == "import":
            assert worker.process_one() and SourceImport.objects.get().status == "queued"
        bulk.owner.delete()
    drain()
    row = SourceImport.objects.get() if phase == "import" else OrganizationScanProject.objects.get()
    assert row.status == "failed" and row.diagnostic_code == "owner_access_revoked"
    if phase == "import":
        # The actor still has the project role needed to read the import's journal.
        url = f"/api/v1/projects/{row.project_id}/source-imports/{row.pk}/journal"
        journal = bulk.client.get(url).json()
        assert journal["entries"][-1]["diagnostic_code"] == "owner_access_revoked"
    assert post(bulk).status_code == bulk.client.get(bulk.url).status_code == 403
    assert bulk.pages == ([] if phase == "queued" else [(14, 1)])
    assert not bulk.exports and not ScanRun.objects.exists()


def test_changed_connection_is_never_used_for_an_old_request(bulk):
    start(bulk)
    RepositoryConnection.objects.filter(project=bulk.project).update(revision=2)
    drain()
    result = report(bulk)
    assert result["status"] == "failed" and result["failed_projects"] == 1
    assert result["results"][0]["diagnostic_code"] == "connection_changed"
    assert not bulk.calls and not SourceImport.objects.exists()


def test_later_listing_failure_preserves_already_discovered_branches(bulk):
    bulk.refs[14] = ["main", *(f"private/{i}" for i in range(499)), BRANCH]
    bulk.errors[14, 6] = gitlab.FetchError("remote_unavailable")
    start(bulk)
    assert worker.process_one()
    assert OrganizationScanProject.objects.get().page == 6
    assert SourceImport.objects.get().ref == "main"
    # The next tick must process the queued import and continue branch discovery.
    assert worker.process_one()
    assert not worker.process_one()
    result = report(bulk)
    assert result["failed_projects"] == result["branches"] == 1
    issue, branch = result["results"]
    assert issue["ref"] is None and issue["diagnostic_code"] == "remote_unavailable"
    assert branch["ref"] == "main" and branch["run_id"] == str(ScanRun.objects.get().pk)
    assert bulk.exports == [14]


def test_result_pages_keep_overall_counts_and_respect_access_changes(bulk):
    bulk.refs[14] = [f"release/{i}" for i in range(51)]
    start(bulk)
    assert worker.process_one()
    first = report(bulk)
    assert len(first["results"]) == 50 and first["next_page"] == 2
    last = report(bulk, page=first["next_page"])
    assert len(last["results"]) == 1 and last["next_page"] is None
    assert first["branches"] == last["branches"] == 51
    assert {r["ref"] for r in first["results"] + last["results"]} == set(bulk.refs[14])
    assert bulk.client.get(bulk.url, {"page": 0}).status_code == 400
    Membership.objects.filter(user=bulk.actor).delete()
    assert not report(bulk)["results"]
    OrganizationMembership.objects.create(organization=bulk.org, user=bulk.viewer, role="owner")
    assert api(bulk.viewer).get(bulk.url).json() == {"batch": None}


def test_manual_sonar_after_an_incomplete_plan_does_not_reopen_the_batch(bulk):
    start(bulk)
    drain()
    run = ScanRun.objects.get()
    assert not SonarSubmission.objects.exists()
    ScanRun.objects.update(status="completed", finished_at=timezone.now())
    SonarSubmission.objects.create(
        run=run, request_key=uuid.uuid4(), requested_by=bulk.actor, binding_hash="a" * 64
    )
    data = report(bulk)
    assert data["status"] == "partial"
    assert data["finished_branches"] == 1
    assert data["results"][0]["diagnostic_code"] == "incomplete_static_plan"


@pytest.mark.parametrize("expired", [False, True])
def test_all_nine_scanners_are_scheduled_and_batch_waits_for_each_sonar_submission(
    bulk, settings, tmp_path, monkeypatch, expired
):
    install_profiles(settings, tmp_path, bulk.project)
    bulk.refs[14].append(BRANCH)
    cfg = {
        "origin": "https://sonar.example.invalid",
        "project_key": "demo",
        "gitlab_project_id": 14,
        "gitlab_instance_url": ORIGIN,
        "gitlab_ref": "main",
        "ci_ref_projects": {f"refs/heads/{BRANCH}": "demo-stable"},
        "submission": {
            "image": "sonarsource/sonar-scanner-cli@sha256:" + "1" * 64,
            "server_ref": "pinned",
        },
    }
    monkeypatch.setattr(sonar_execution, "binding", lambda project: cfg)
    start(bulk)
    drain()
    jobs = {job.run.snapshot.origin["ref"]: job for job in SonarSubmission.objects.all()}
    assert set(jobs) == {"main", BRANCH}
    for ref, job in jobs.items():
        assert job.status == "queued" and job.ci_evidence is None
        target = "demo" if ref == "main" else "demo-stable"
        assert sonar_execution.bound_options(job)["project_key"] == target
        assert set(job.run.jobs.values_list("scanner", flat=True)) == SCANNERS - {"sonar"}
        plan = {p["scanner"]: p["status"] for p in job.run.profile["static_plan"]}
        assert plan == dict.fromkeys(SCANNERS, "scheduled")
    assert not CICheck.objects.exists() and not DastRun.objects.exists()
    ScanRun.objects.update(status="completed", coverage="complete", finished_at=timezone.now())
    sonar_execution.finish(jobs["main"], "submitted")
    waiting = report(bulk)
    assert waiting["status"] == "running" and waiting["finished_branches"] == 1
    if expired:
        SonarSubmission.objects.filter(pk=jobs[BRANCH].pk).update(
            created_at=timezone.now() - timedelta(hours=2)
        )
    else:
        sonar_execution.finish(jobs[BRANCH], "submitted")
    done = report(bulk)
    assert done["status"] == ("partial" if expired else "completed")
    assert done["finished_branches"] == 2
    by_ref = {item["ref"]: item for item in done["results"]}
    assert by_ref["main"]["status"] == "completed"
    assert by_ref[BRANCH]["diagnostic_code"] == ("sonar_submission_failed" if expired else "")
