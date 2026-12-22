import io

import pytest
from core import gitlab
from core.models import RepositoryConnection, SourceImport, SourceSnapshot
from core.project_languages import save_languages
from django.core.management import call_command
from django.utils import timezone

from services.fetcher.__main__ import process_one
from tests.gitlab_fixture import gitlab_server as gitlab_server
from tests.integration.test_execution import job as job
from tests.integration.test_portfolio import client
from tests.integration.test_repositories import source as source
from tests.integration.test_repositories import submit

pytestmark = pytest.mark.django_db(transaction=True)


def linked(project):
    return RepositoryConnection.objects.create(
        project=project,
        instance_id="test",
        secret_ref="private",
        remote_project_id=77,
        repository_path="test/demo",
        web_url="https://example.org/test/demo",
        default_branch="main",
        allowed_refs=["main"],
        verified_at=timezone.now(),
        languages=["Java", "Kotlin"],
    )


def test_zip_projects_get_source_language_shares_and_search_without_an_extra_request(job):
    run, _, user, viewer = job
    view = client(viewer)
    for project in (
        view.get(f"/api/v1/projects/{run.project_id}").data,
        view.get("/api/v1/projects").data["results"][0],
        view.get("/api/v1/projects/portfolio", {"q": "pYtHon"}).data["results"][0]["project"],
    ):
        assert project["language_percentages"] == {"Python": 100}
        assert project["repository_languages"] == ["Python"]
        assert project["language_source"] == "snapshot"
        assert project["technology_stack"] == ""
        assert "manifest" not in project and "demo.py" not in str(project)
    SourceSnapshot.objects.filter(pk=run.snapshot_id).update(language_percentages={})
    call_command("refresh_project_languages", "--snapshots", stdout=io.StringIO())
    run.snapshot.refresh_from_db()
    assert run.snapshot.language_percentages == {"Python": 100}


def test_repository_shares_take_precedence_and_do_not_leak_across_rebinds(job):
    run, _, user, viewer = job
    p = run.project
    p.technology_stack = "Internal platform"
    p.save()
    c = linked(p)
    view = client(viewer)
    url = f"/api/v1/projects/{p.id}"
    legacy = view.get(url).data
    assert legacy["language_source"] == "gitlab"
    assert legacy["repository_languages"] == ["Java", "Kotlin"]
    assert legacy["language_percentages"] == {}
    snapshot = run.snapshot
    snapshot.origin = {"kind": "gitlab", "remote_project_id": 77, "web_url": c.web_url}
    snapshot.save(update_fields=["origin"])
    assert view.get(url).data["language_percentages"] == {"Python": 100}
    RepositoryConnection.objects.filter(pk=c.id).update(remote_project_id=78, revision=2)
    assert view.get(url).data["language_percentages"] == {}
    metadata = {"languages": ["Java", "Kotlin"], "language_percentages": {"Java": 75, "Kotlin": 25}}
    assert not save_languages(c, metadata)
    c.refresh_from_db()
    assert save_languages(c, metadata)
    result = view.get("/api/v1/projects/portfolio", {"q": "Kotlin"}).data["results"][0]["project"]
    assert result["technology_stack"] == "Internal platform"
    assert result["language_source"] == "gitlab"
    assert result["language_percentages"] == metadata["language_percentages"]
    assert not view.get("/api/v1/projects/portfolio", {"q": "Python"}).data["results"]


def test_metadata_refresh_never_fetches_code_or_changes_the_binding(source, monkeypatch):
    first, _, _, c, _, _ = source
    connection = RepositoryConnection.objects.get(project_id=first.project_id)
    revision = connection.revision
    calls = []

    def response(b, path):
        calls.append(path)
        assert b["project_id"] == 7 and path == "/languages"
        if len(calls) > 1:
            raise gitlab.FetchError("remote_unavailable")
        return {"Java": 90.25, "CSS": 9.75}

    monkeypatch.setattr(gitlab, "get", response)
    for metric in ["gitlab_measured=1", "gitlab_unavailable=1"]:
        output = io.StringIO()
        call_command(
            "refresh_project_languages",
            "--gitlab",
            "--project",
            str(first.project_id),
            stdout=output,
        )
        assert metric in output.getvalue()
        connection.refresh_from_db()
        assert connection.language_percentages == {"Java": 90.25, "CSS": 9.75}
        assert connection.revision == revision
        assert c.get(f"/api/v1/projects/{first.project_id}").data["repository_languages"] == [
            "CSS",
            "Java",
        ]
    assert calls == ["/languages", "/languages"]
    assert not SourceImport.objects.exists()


def test_successful_fetch_refreshes_language_metadata_without_rebinding(source, monkeypatch):
    first, _, _, c, _, _ = source
    connection = RepositoryConnection.objects.get(project_id=first.project_id)
    revision = connection.revision
    original = gitlab.get

    def response(b, path, *args, **kwargs):
        if path == "/languages":
            return {"Python": 98.4, "Shell": 1.6}
        return original(b, path, *args, **kwargs)

    monkeypatch.setattr(gitlab, "get", response)
    assert submit(source).status_code == 202
    assert process_one()
    connection.refresh_from_db()
    assert connection.revision == revision
    project = c.get(f"/api/v1/projects/{first.project_id}").data
    assert project["language_source"] == "gitlab"
    assert project["language_percentages"] == {"Python": 98.4, "Shell": 1.6}


@pytest.mark.parametrize("empty", [True, False, None])
def test_empty_repo_requires_positive_confirmation(source, monkeypatch, empty):
    first, _, _, c, _, _ = source

    def response(b, path):
        assert path in ("", "/languages")
        return {} if path else {"id": 7, "empty_repo": empty, "default_branch": "main"}

    monkeypatch.setattr(gitlab, "get", response)
    call_command("refresh_project_languages", "--gitlab", stdout=io.StringIO())
    project = c.get(f"/api/v1/projects/{first.project_id}").data
    assert project["repository_empty"] is (empty is True)
    assert not project["language_percentages"]
    assert project["language_source"] == "none"
