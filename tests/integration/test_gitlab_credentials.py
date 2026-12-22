import json
import stat

import pytest
from core.models import AuditEvent, OrganizationMembership, RepositoryConnection

from tests.integration.test_repositories import (
    api,
)
from tests.integration.test_repositories import (
    gitlab_server as gitlab_server,
)
from tests.integration.test_repositories import (
    job as job,
)
from tests.integration.test_repositories import (
    source as source,
)

pytestmark = pytest.mark.django_db(transaction=True)


def payload(s, **changes):
    _, _, _, _, server, _ = s
    return {
        "instance_url": server.url,
        "remote_project_id": 7,
        "token": server.token,
        "allowed_refs": ["main"],
        **changes,
    }


def test_ui_save_verified_private_credential_never_returns_token(source, settings):
    first, user, viewer, c, server, path = source
    endpoint = f"/api/v1/projects/{first.project_id}/repository/credentials"
    from rest_framework.test import APIClient

    settings.AUTH_MODE = "local"
    csrf = APIClient(enforce_csrf_checks=True)
    csrf.force_login(user)
    assert csrf.post(endpoint, payload(source), format="json").status_code == 403
    result = c.post(endpoint, payload(source), format="json")
    assert result.status_code == 200
    assert result.data["connection"]["ready"]
    assert RepositoryConnection.objects.get().language_percentages == {"Python": 100.0}
    assert server.token.encode() not in result.content
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    data = json.loads(path.read_text())
    ref = RepositoryConnection.objects.get().secret_ref
    assert data["credentials"][ref]["token"] == server.token
    assert data["credentials"][ref]["platform_project_id"] == str(first.project_id)
    assert AuditEvent.objects.filter(action="repository.credential_saved").count() == 1
    assert api(viewer).post(endpoint, payload(source), format="json").status_code == 403
    assert (
        server.token.encode()
        not in api(viewer).get(f"/api/v1/projects/{first.project_id}/repository").content
    )


def test_language_refresh_preserves_binding_and_clears_stale_shares(source, monkeypatch):
    from core import gitlab

    run, _, _, client, _, _ = source
    link = RepositoryConnection.objects.get()
    assert link.language_percentages == {"Python": 100.0}
    endpoint = f"/api/v1/projects/{run.project_id}/repository"
    get = gitlab.get
    ratios = {"Python": 65.3, "TypeScript": 34.7}
    monkeypatch.setattr(
        gitlab, "get", lambda b, path: ratios if path == "/languages" else get(b, path)
    )
    reverified = client.post(endpoint, {"secret_ref": "scoped"}, format="json")
    assert reverified.status_code == 200
    assert reverified.data["connection"]["revision"] == link.revision
    link.refresh_from_db()
    assert link.languages == ["Python", "TypeScript"]
    assert link.language_percentages == ratios
    saved = client.post(endpoint + "/credentials", payload(source), format="json")
    assert saved.status_code == 200
    ratios.clear()
    refreshed = client.post(endpoint + "/credentials", payload(source), format="json")
    assert refreshed.status_code == 200
    link.refresh_from_db()
    assert link.revision == saved.data["connection"]["revision"]
    assert link.languages == []
    assert link.language_percentages == {}


def test_new_origin_requires_explicit_org_owner_approval(source):
    first, user, _, c, _, path = source
    path.write_text(json.dumps({"instances": {}, "credentials": {}}))
    endpoint = f"/api/v1/projects/{first.project_id}/repository/credentials"
    assert c.post(endpoint, payload(source), format="json").status_code == 403
    assert (
        c.post(endpoint, payload(source, approve_instance=True), format="json").status_code == 403
    )
    OrganizationMembership.objects.create(
        user=user, organization=first.project.organization, role="owner"
    )
    assert c.post(endpoint, payload(source), format="json").status_code == 403
    result = c.post(endpoint, payload(source, approve_instance=True), format="json")
    assert result.status_code == 200
    instance = next(iter(json.loads(path.read_text())["instances"].values()))
    assert instance["organization_id"] == str(first.project.organization_id)
    assert AuditEvent.objects.filter(action="gitlab.instance_approved").count() == 1


def test_bad_token_input_and_remote_failure_do_not_replace_connection(source):
    first, _, _, c, _, path = source
    endpoint = f"/api/v1/projects/{first.project_id}/repository/credentials"
    before = path.read_bytes()
    old = RepositoryConnection.objects.get()
    for changes in [
        {"token": "bad-token-value"},
        {"token": "token\ninvalid"},
        {"remote_project_id": -1},
        {"instance_url": "https://gitlab.invalid/repository"},
        {"instance_url": "https://[bad"},
        {"allowed_refs": []},
        {"extra": True},
    ]:
        result = c.post(endpoint, payload(source, **changes), format="json")
        assert result.status_code == 400, changes.keys()
        assert path.read_bytes() == before
        old.refresh_from_db()
        assert old.secret_ref == "scoped" and old.revision == 1


def test_provision_db_failure_keeps_original_config(source, monkeypatch):
    first, _, _, c, _, path = source
    before = path.read_bytes()

    def fail(**kwargs):
        raise RuntimeError("audit unavailable")

    monkeypatch.setattr(AuditEvent.objects, "create", fail)
    with pytest.raises(RuntimeError):
        c.post(
            f"/api/v1/projects/{first.project_id}/repository/credentials",
            payload(source),
            format="json",
        )
    assert path.read_bytes() == before
    assert RepositoryConnection.objects.get().secret_ref == "scoped"


def test_db_commit_failure_restores_private_backing(source, monkeypatch):
    from django.db import DatabaseError, connection

    first, _, _, c, _, path = source
    before = path.read_bytes()
    original = connection.commit
    failed = False

    def fail_once():
        nonlocal failed
        if not failed:
            failed = True
            raise DatabaseError("simulated commit failure")
        return original()

    monkeypatch.setattr(connection, "commit", fail_once)
    with pytest.raises(DatabaseError):
        c.post(
            f"/api/v1/projects/{first.project_id}/repository/credentials",
            payload(source),
            format="json",
        )
    assert json.loads(path.read_text()) == json.loads(before)
    assert RepositoryConnection.objects.get().secret_ref == "scoped"


def test_token_rotation_increments_connection_revision_but_reverify_does_not(source, monkeypatch):
    from datetime import timedelta

    from core import gitlab_credentials
    from core.ci import token_valid
    from core.models import CIToken
    from django.utils import timezone

    first, user, _, c, _, path = source
    endpoint = f"/api/v1/projects/{first.project_id}/repository/credentials"
    saved = c.post(endpoint, payload(source), format="json")
    revision = saved.data["connection"]["revision"]
    connection = RepositoryConnection.objects.get()
    row = CIToken.objects.create(
        project=first.project,
        connection=connection,
        connection_revision=revision,
        issued_by=user,
        name="rotation test",
        token_sha256="f" * 64,
        expires_at=timezone.now() + timedelta(hours=1),
    )
    assert token_valid(row)
    assert (
        c.post(endpoint, payload(source), format="json").data["connection"]["revision"] == revision
    )
    remote = {
        k: getattr(connection, k)
        for k in ("repository_path", "web_url", "default_branch", "languages")
    }
    monkeypatch.setattr(gitlab_credentials, "remote_project", lambda b: remote)
    changed = c.post(endpoint, payload(source, token="fixture-new-read-only-token"), format="json")
    assert changed.status_code == 200 and changed.data["connection"]["revision"] == revision + 1
    assert not token_valid(row)
    assert (
        json.loads(path.read_text())["credentials"][connection.secret_ref]["token"]
        == "fixture-new-read-only-token"
    )
