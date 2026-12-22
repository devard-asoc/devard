import fcntl
import json

import pytest
import requests
from core.models import AuditEvent, Membership, Organization, Project, RepositoryConnection
from django.db import DatabaseError, connection, transaction

from infra.ops import gitlab_import

URL = "https://git.company.test"
TOKEN = "test-only-read"
ROW = {"id": 14, "path_with_namespace": "team/app", "default_branch": "main"}


def fake_api(monkeypatch, pages, *, details=ROW, missing_ref=False, branches=None):
    calls = []

    def get(session, url, **kwargs):
        assert kwargs.get("headers", session.headers)["PRIVATE-TOKEN"] == TOKEN
        assert not session.trust_env and session.verify and not kwargs["allow_redirects"]
        assert url.startswith(URL + "/api/v4/")
        path = url.removeprefix(URL + "/api/v4/")
        calls.append(path)
        if path == "user":
            data = {"id": 1}
        elif path == "projects":
            assert "membership" not in kwargs["params"]
            data = pages[kwargs["params"]["id_after"]]
        elif path.endswith("/branches/main"):
            data = 404 if missing_ref else {"name": "main", "commit": {"id": "4" * 40}}
        elif path.endswith("/branches?per_page=1"):
            data = branches
        elif path.endswith("/languages"):
            data = {"Python": 100.0}
        elif path == "projects/14":
            data = details
        else:
            raise AssertionError(path)
        r = requests.Response()
        r.status_code = data if type(data) is int else 200
        r._content = json.dumps(data).encode()
        r._content_consumed = True
        return r

    monkeypatch.setattr(requests.Session, "get", get)
    return calls


@pytest.fixture
def target(db, settings, tmp_path, django_user_model):
    settings.GITLAB_CONFIG_PATH = tmp_path / "gitlab.json"
    actor = django_user_model.objects.create(username="operator", is_superuser=True)
    return actor, Organization.objects.create(name="Org")


def test_visible_including_archives_default_branch_replay(monkeypatch, target, capsys):
    rows = {0: [dict(ROW, archived=True)], 14: [dict(ROW, id=27, default_branch=None)], 27: []}
    fake_api(monkeypatch, rows)
    assert gitlab_import.run(*target, URL, TOKEN, False) == 1
    assert not Project.objects.exists()
    for _ in range(2):
        assert gitlab_import.run(*target, URL, TOKEN, True) == 1
    project = Project.objects.get()
    assert project.name == "team/app"
    assert project.organization == target[1]
    assert RepositoryConnection.objects.get().allowed_refs == ["main"]
    assert RepositoryConnection.objects.get().language_percentages == {"Python": 100.0}
    assert AuditEvent.objects.filter(action="repository.credential_saved").count() == 1
    output = capsys.readouterr().out
    assert "no_default_branch" in output and "existing" in output and TOKEN not in output


def test_failed_validation_leaves_no_project(monkeypatch, target):
    fake_api(monkeypatch, {0: [ROW], 14: []})
    from core import gitlab_credentials
    from core.gitlab import FetchError

    def denied(*a, **kw):
        raise FetchError("remote_access_denied")

    monkeypatch.setattr(gitlab_credentials, "remote_project", denied)
    assert gitlab_import.run(*target, URL, TOKEN, True) == 1
    assert not Project.objects.exists()
    assert not RepositoryConnection.objects.exists()


def test_verified_empty_repo_can_be_connected_once(monkeypatch, target, capsys):
    fake_api(
        monkeypatch,
        {0: [ROW], 14: []},
        details=dict(ROW, empty_repo=True),
        missing_ref=True,
        branches=[],
    )
    assert gitlab_import.run(*target, URL, TOKEN, False) == 0
    assert not Project.objects.exists()
    for _ in range(2):
        assert gitlab_import.run(*target, URL, TOKEN, True) == 0
    assert RepositoryConnection.objects.get().allowed_refs == ["main"]
    output = capsys.readouterr().out
    assert "available_empty" in output and "added_empty" in output and "existing" in output


@pytest.mark.parametrize(
    "empty,branches", [(False, []), (True, 403), (True, [{"name": "dev"}]), (True, None)]
)
def test_missing_ref_alone_does_not_grant_access(monkeypatch, target, settings, empty, branches):
    fake_api(
        monkeypatch,
        {0: [ROW], 14: []},
        details=dict(ROW, empty_repo=empty),
        missing_ref=True,
        branches=branches,
    )
    assert gitlab_import.run(*target, URL, TOKEN, True) == 1
    assert not Project.objects.exists()
    assert not settings.GITLAB_CONFIG_PATH.exists()


@pytest.mark.parametrize("apply", [False, True])
@pytest.mark.parametrize(
    "change", [{"path_with_namespace": "team/moved"}, {"default_branch": "dev"}]
)
def test_stale_discovery_rejected(monkeypatch, target, settings, change, apply):
    fake_api(monkeypatch, {}, details={**ROW, **change})
    result = gitlab_import.connect(*target, URL, TOKEN, ROW, apply)
    assert result == "remote_metadata_invalid"
    assert not Project.objects.exists()
    assert not settings.GITLAB_CONFIG_PATH.exists()


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("existing", [False, True])
def test_commit_failure_restores_config_under_lock(monkeypatch, target, settings, existing):
    from core.gitlab_credentials import write

    fake_api(monkeypatch, {})
    path = settings.GITLAB_CONFIG_PATH
    before = {"instances": {"other": {"url": "https://other.test"}}, "credentials": {}}
    if existing:
        write(before)

    def fail_commit():
        assert json.loads(path.read_text())["credentials"]
        with path.with_suffix(".json.lock").open() as lock, pytest.raises(BlockingIOError):
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        raise DatabaseError("simulated commit failure")

    with monkeypatch.context() as patch:
        patch.setattr(connection, "commit", fail_commit)
        with pytest.raises(DatabaseError, match="simulated commit failure"):
            gitlab_import.connect(*target, URL, TOKEN, ROW, True)
    if existing:
        assert json.loads(path.read_text()) == before
    else:
        assert not path.exists()
    for model in (Project, Membership, RepositoryConnection, AuditEvent):
        assert not model.objects.exists()


def test_apply_cannot_release_lock_before_outer_commit(monkeypatch, target, settings):
    fake_api(monkeypatch, {})
    with transaction.atomic(), pytest.raises(RuntimeError, match="durable"):
        gitlab_import.connect(*target, URL, TOKEN, ROW, True)
    assert not settings.GITLAB_CONFIG_PATH.exists()
    assert not Project.objects.exists()


@pytest.mark.parametrize("pages", [{0: 302}, {0: 401}, {0: [ROW], 14: [ROW]}])
def test_stop_on_redirect_unauthorized_or_stuck_cursor(monkeypatch, pages):
    fake_api(monkeypatch, pages)
    with pytest.raises(gitlab_import.DiscoveryError):
        list(gitlab_import.discover(URL, TOKEN))


def test_non_admin_rejected_before_discovery(target):
    actor, org = target
    actor.is_superuser = False
    with pytest.raises(gitlab_import.DiscoveryError):
        gitlab_import.run(actor, org, URL, TOKEN, True)
