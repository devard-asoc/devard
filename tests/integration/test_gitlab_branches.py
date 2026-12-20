"""The picker lists metadata only, with separate authorization for draft and saved connections."""

import json

import pytest
from core import gitlab
from core.models import (
    AuditEvent,
    Membership,
    OrganizationMembership,
    RepositoryConnection,
    SourceImport,
)
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from tests.integration.test_repositories import api
from tests.integration.test_repositories import gitlab_server as gitlab_server
from tests.integration.test_repositories import job as job
from tests.integration.test_repositories import source as source

pytestmark = pytest.mark.django_db(transaction=True)


def endpoint(s):
    return f"/api/v1/projects/{s[0].project_id}/repository/branches"


def commits(s):
    return f"/api/v1/projects/{s[0].project_id}/repository/commits"


def preview(s, **changes):
    return {"instance_url": s[4].url, "remote_project_id": 7, "token": s[4].token, **changes}


def test_preview_without_saved_connection_or_credential_does_not_write(source):
    _, _, _, client, server, path = source
    RepositoryConnection.objects.all().delete()
    config = json.loads(path.read_bytes())
    config["credentials"] = {}
    path.write_text(json.dumps(config))
    before, events = path.read_bytes(), AuditEvent.objects.count()
    server.branches = [
        {"name": "dev", "commit": {"message": "not for UI"}},
        {"name": "release/RC-1", "default": True},
        {"name": "dev"},
        {"name": "bad..name"},
    ]
    result = client.post(endpoint(source), preview(source), format="json")
    assert result.status_code == 200
    assert result.json() == {
        "branches": ["dev", "release/RC-1"],
        "default_branch": "release/RC-1",
        "next_page": None,
        "empty": False,
    }
    assert "no-store" in result["Cache-Control"]
    assert server.token.encode() not in result.content
    assert path.read_bytes() == before
    assert AuditEvent.objects.count() == events
    assert not RepositoryConnection.objects.exists() and not SourceImport.objects.exists()


def test_saved_connection_filters_all_pages_and_never_exposes_hidden_default(source):
    first, _, _, client, server, _ = source
    server.branches = [{"name": f"hidden/{i}"} for i in range(100)]
    server.branches[0]["default"] = True
    server.branches.extend([{"name": "main"}, {"name": "release/Q4"}, {"name": "release/../bad"}])
    result = client.get(endpoint(source), {"revision": 1})
    assert result.status_code == 200
    assert result.json() == {
        "branches": ["main", "release/Q4"],
        "default_branch": None,
        "next_page": None,
        "empty": False,
    }
    assert "no-store" in result["Cache-Control"]
    assert not SourceImport.objects.exists()
    dev = get_user_model().objects.create_user(username="branch-dev")
    Membership.objects.create(project=first.project, user=dev, role="developer")
    assert api(dev).get(endpoint(source)).json() == result.json()
    assert api(dev).post(endpoint(source), preview(source), format="json").status_code == 403


def test_preview_requires_explicit_approval_and_never_persists_new_origin(source):
    first, user, _, client, server, path = source
    path.write_text(json.dumps({"instances": {}, "credentials": {}}))
    before = path.read_bytes()
    n = len(server.requests)
    for consent in (False, True):
        assert (
            client.post(
                endpoint(source), preview(source, approve_instance=consent), format="json"
            ).status_code
            == 403
        )
    assert len(server.requests) == n
    OrganizationMembership.objects.create(
        user=user, organization=first.project.organization, role="owner"
    )
    result = client.post(endpoint(source), preview(source, approve_instance=True), format="json")
    assert result.status_code == 200 and result.json()["branches"] == ["main"]
    assert path.read_bytes() == before


def test_branch_choice_permissions_and_input_validation(source, settings):
    _, user, viewer, client, server, _ = source
    url = endpoint(source)
    before = len(server.requests)
    assert api(viewer).get(url).status_code == 403
    assert api(viewer).post(url, preview(source), format="json").status_code == 403
    outsider = get_user_model().objects.create_user(username="outsider")
    assert api(outsider).get(url).status_code == 404
    settings.AUTH_MODE = "local"
    csrf = APIClient(enforce_csrf_checks=True)
    csrf.force_login(user)
    assert csrf.post(url, preview(source), format="json").status_code == 403
    for data in (
        {"page": 0},
        {"page": "x"},
        {"instance_url": server.url},
        {"token": "not-accepted"},
    ):
        assert client.get(url, data).status_code == 400
    for data in ({"page": 0}, {"allowed_refs": ["*"]}, {"token": "short"}, {"secret_ref": "any"}):
        assert client.post(url, preview(source, **data), format="json").status_code == 400
    assert client.get(url, {"revision": 2}).status_code == 409
    assert len(server.requests) == before


def test_no_usable_branches_does_not_invent_main(source):
    _, _, _, client, server, _ = source
    url = endpoint(source)
    server.branches = [{"name": "outside", "default": True}]
    saved = client.get(url).json()
    assert not saved["empty"] and saved["branches"] == [] and saved["default_branch"] is None
    server.branches = []
    saved = client.get(url).json()
    assert saved["empty"] and saved["branches"] == [] and saved["default_branch"] is None
    assert saved["empty_repo"] is None
    assert client.post(url, preview(source), format="json").json()["default_branch"] is None
    server.empty_repo = True
    draft = client.post(url, preview(source), format="json").json()
    assert draft["empty"] and draft["branches"] == [] and draft["default_branch"] == "main"
    assert draft["empty_repo"] is True
    saved = client.get(url).json()
    assert saved["empty_repo"] is True and saved["default_branch"] is None
    server.empty_repo = False
    saved = client.get(url).json()
    assert saved["empty"] and saved["empty_repo"] is False
    server.branches = [{"name": "main", "default": True}]
    refreshed = client.get(url).json()
    assert not refreshed["empty"] and refreshed["branches"] == ["main"]
    assert refreshed["default_branch"] == "main"


@pytest.mark.parametrize("state", [True, False, None])
def test_missing_branch_is_not_queued_even_from_an_old_form(source, state):
    first, _, _, client, server, _ = source
    server.branches = []
    server.empty_repo = state
    url = f"/api/v1/projects/{first.project_id}/source-imports"
    for payload in ({"ref": "main"}, {"ref": "main", "connection_revision": 1}):
        response = client.post(url, payload, format="json", HTTP_IDEMPOTENCY_KEY="absent")
        assert response.status_code == 409
        assert response.json()["code"] == ("repository_empty" if state else "ref_not_found")
        assert server.token.encode() not in response.content
        assert not SourceImport.objects.exists()
    # A first commit should be visible on refresh without provisioning a new credential.
    server.empty_repo = False
    server.branches = [{"name": "main", "default": True}]
    assert client.get(endpoint(source)).json()["branches"] == ["main"]


@pytest.mark.parametrize("failure", ["remote_access_denied", "remote_unavailable", "invalid"])
def test_failed_metadata_lookup_does_not_claim_repository_is_empty(source, monkeypatch, failure):
    _, _, _, client, server, _ = source
    server.branches = []
    original = gitlab.get

    def unavailable(b, path, **kwargs):
        if path == "":
            if failure == "invalid":
                return {"id": 77, "empty_repo": True}
            raise gitlab.FetchError(failure)
        return original(b, path, **kwargs)

    monkeypatch.setattr(gitlab, "get", unavailable)
    result = client.get(endpoint(source))
    assert result.status_code == (400 if failure == "remote_access_denied" else 503)
    assert b"empty_repo" not in result.content


@pytest.mark.parametrize("change", ["revision", "account", "scope"])
def test_branch_preflight_is_outside_lock_and_rechecks_access(source, monkeypatch, change):
    from django.db import connection

    first, user, _, client, _, path = source
    original = gitlab.resolve

    def changed(*args, **kwargs):
        assert not connection.in_atomic_block
        sha = original(*args, **kwargs)
        if change == "revision":
            RepositoryConnection.objects.update(revision=2)
        elif change == "account":
            get_user_model().objects.filter(pk=user.pk).update(is_active=False)
        else:
            config = json.loads(path.read_bytes())
            config["credentials"]["scoped"]["allowed_refs"] = ["release/*"]
            path.write_text(json.dumps(config))
        return sha

    monkeypatch.setattr(gitlab, "resolve", changed)
    response = client.post(
        f"/api/v1/projects/{first.project_id}/source-imports",
        {"ref": "main"},
        format="json",
        HTTP_IDEMPOTENCY_KEY="stale-scope",
    )
    assert response.status_code == (404 if change == "account" else 409)
    assert not SourceImport.objects.exists()


def test_invalid_and_expired_bindings_do_not_reveal_credentials(source):
    _, _, _, client, server, path = source
    url = endpoint(source)
    result = client.post(url, preview(source, token="invalid-fixture-token"), format="json")
    assert result.status_code == 400 and b"invalid-fixture-token" not in result.content
    server.branches = [{"name": "main", "default": "yes"}]
    err = client.get(url)
    assert err.status_code == 503 and server.token.encode() not in err.content
    config = json.loads(path.read_bytes())
    config["credentials"]["scoped"]["project_id"] = 8
    path.write_text(json.dumps(config))
    n = len(server.requests)
    assert client.get(url).status_code == 409
    assert len(server.requests) == n


def test_large_repository_can_continue_without_losing_branches(source):
    _, _, _, client, server, _ = source
    server.branches = [{"name": f"release/{i}"} for i in range(501)]
    server.branches[-1]["default"] = True
    url = endpoint(source)
    first = client.get(url).json()
    assert len(first["branches"]) == 500 and first["next_page"] == 6
    second = client.get(url, {"page": first["next_page"]}).json()
    assert second == {
        "branches": ["release/500"],
        "default_branch": "release/500",
        "empty": False,
        "next_page": None,
    }
    assert client.post(url, preview(source, page=6), format="json").json() == second

    # A batch containing only out-of-scope names must not masquerade as an empty repository.
    server.branches = [{"name": f"private/{i}"} for i in range(500)] + [{"name": "main"}]
    hidden = client.get(url).json()
    assert hidden == {"branches": [], "default_branch": None, "next_page": 6, "empty": False}
    assert client.get(url, {"page": hidden["next_page"]}).json()["branches"] == ["main"]


def test_connection_change_during_read_or_before_submission_is_rejected(source, monkeypatch):
    first, _, _, client, _, _ = source

    def change(*args):
        RepositoryConnection.objects.update(revision=2)
        return {"branches": ["main"], "default_branch": "main", "next_page": None, "empty": False}

    monkeypatch.setattr(gitlab, "branch_choices", change)
    assert client.get(endpoint(source)).status_code == 409
    result = client.post(
        f"/api/v1/projects/{first.project_id}/source-imports",
        {"ref": "main", "connection_revision": 1},
        format="json",
        HTTP_IDEMPOTENCY_KEY="stale",
    )
    assert result.status_code == 409
    assert not SourceImport.objects.exists()


def test_commits_only_return_minimal_metadata_from_resolved_branch(source):
    first, _, _, _, server, path = source
    dev = get_user_model().objects.create_user(username="history-reader")
    Membership.objects.create(project=first.project, user=dev, role="developer")
    head = "a" * 40
    server.branches.append({"name": "release/Q4", "commit": {"id": head}})
    server.commits = [
        {
            "id": head,
            "title": "  Release\n   candidate  ",
            "committed_date": "2026-01-12T11:12:13Z",
            "message": "Internal notes",
            "author_email": "private@example.invalid",
            "parent_ids": [server.first],
        }
    ]
    before, events = path.read_bytes(), AuditEvent.objects.count()
    result = api(dev).get(commits(source), {"ref": "release/Q4", "revision": 1})
    assert result.status_code == 200 and "no-store" in result["Cache-Control"]
    assert result.json() == {
        "commits": [
            {"sha": head, "title": "Release candidate", "committed_at": "2026-01-12T11:12:13Z"}
        ],
        "head_sha": head,
        "next_page": None,
    }
    assert server.requests[-2].endswith("/branches/release%2FQ4")
    assert server.commit_queries == [{"ref_name": [head], "page": ["1"], "per_page": ["30"]}]
    assert path.read_bytes() == before and AuditEvent.objects.count() == events
    assert not SourceImport.objects.exists()


def test_commit_history_permissions_and_ref_scope_apply_before_gitlab_request(source):
    _, _, viewer, client, server, _ = source
    url = commits(source)
    before = len(server.requests)
    assert api(viewer).get(url, {"ref": "main"}).status_code == 403
    outsider = get_user_model().objects.create_user(username="unrelated-history-reader")
    assert api(outsider).get(url, {"ref": "main"}).status_code == 404
    assert client.get(url, {"ref": "main", "revision": 2}).status_code == 409
    for query in [
        {},
        {"ref": "development"},
        {"ref": "release/../main"},
        {"ref": "main", "page": 0},
        {"ref": "main", "head_sha": "not-a-hash"},
        {"ref": "main", "ref_name": "other"},
        {"ref": "main", "token": "not-accepted"},
    ]:
        assert client.get(url, query).status_code == 400
    assert len(server.requests) == before
    assert client.get(url, {"ref": "release/deleted"}).status_code == 409
    assert not server.commit_queries


def test_history_pagination_is_pinned_to_head_and_detects_branch_movement(source):
    _, _, _, client, server, _ = source
    server.commits.extend({"id": f"{i:040x}", "title": f"Commit {i}"} for i in range(1, 31))
    url = commits(source)
    first = client.get(url, {"ref": "main"}).json()
    assert len(first["commits"]) == 30 and first["next_page"] == 2
    query = {"ref": "main", "page": first["next_page"], "head_sha": first["head_sha"]}
    second = client.get(url, query).json()
    assert first["head_sha"] == second["head_sha"] == server.sha
    assert [item["sha"] for item in first["commits"] + second["commits"]] == [
        row["id"] for row in server.commits
    ]
    assert second["next_page"] is None
    assert server.commit_queries[-1] == {
        "ref_name": [server.sha],
        "page": ["2"],
        "per_page": ["30"],
    }
    server.sha = "b" * 40
    assert client.get(url, query).status_code == 409
    assert len(server.commit_queries) == 2


def test_history_rejects_malformed_metadata_and_stale_scope(source, monkeypatch):
    _, _, _, client, server, path = source
    url = commits(source)
    for invalid in ({"id": "not-a-sha"}, {"title": None}, {"committed_date": 42}):
        server.commits = [{"id": server.sha, "title": "private description", **invalid}]
        error = client.get(url, {"ref": "main"})
        assert error.status_code == 503
        assert (
            server.token.encode() not in error.content
            and b"private description" not in error.content
        )

    def change(*args, **kwargs):
        config = json.loads(path.read_bytes())
        config["credentials"]["scoped"]["allowed_refs"] = ["release/*"]
        path.write_text(json.dumps(config))
        return {"commits": [{"title": "hidden"}], "next_page": None, "head_sha": server.sha}

    monkeypatch.setattr(gitlab, "commit_choices", change)
    result = client.get(url, {"ref": "main"})
    assert result.status_code == 409 and b"hidden" not in result.content


def test_history_requires_membership_when_gitlab_returns(source, monkeypatch):
    first, user, _, client, server, _ = source
    original = gitlab.commit_choices

    def revoke(*args, **kwargs):
        result = original(*args, **kwargs)
        Membership.objects.filter(project_id=first.project_id, user=user).delete()
        return result

    monkeypatch.setattr(gitlab, "commit_choices", revoke)
    result = client.get(commits(source), {"ref": "main"})
    assert server.commit_queries
    assert result.status_code == 404 and server.sha.encode() not in result.content


@pytest.mark.parametrize("deactivate", [True, False])
def test_preview_rechecks_account_and_membership_after_loading(source, monkeypatch, deactivate):
    first, user, _, client, server, path = source
    original = gitlab.branch_choices
    before = path.read_bytes()
    server.branches = [{"name": "private-branch"}]

    def revoke(*args, **kwargs):
        result = original(*args, **kwargs)
        if deactivate:
            get_user_model().objects.filter(pk=user.pk).update(is_active=False)
        else:
            Membership.objects.filter(project_id=first.project_id, user=user).delete()
        return result

    monkeypatch.setattr(gitlab, "branch_choices", revoke)
    result = client.post(endpoint(source), preview(source), format="json")
    assert result.status_code == 404 and b"private-branch" not in result.content
    assert path.read_bytes() == before
