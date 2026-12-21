import json
from pathlib import Path

import pytest
from core.authorization import effective_access
from core.models import (
    Group,
    GroupMembership,
    Membership,
    Organization,
    OrganizationMembership,
    Project,
    ProjectFolder,
    ProjectPlacement,
    RepositoryConnection,
    SystemAuditEvent,
)
from django.contrib.auth import get_user_model
from django.utils import timezone
from jsonschema import Draft202012Validator, FormatChecker
from rest_framework.test import APIClient

pytestmark = pytest.mark.django_db
folders = "/api/v1/project-folders"
portfolio = "/api/v1/projects/portfolio"


def client(user):
    api = APIClient()
    api.force_authenticate(user)
    return api


def check_contract(response, schema):
    assert response.status_code in {200, 201}
    contract = json.loads(Path("packages/contracts/openapi.json").read_text())
    Draft202012Validator(
        {"$ref": f"#/components/schemas/{schema}", "components": contract["components"]},
        format_checker=FormatChecker(),
    ).validate(response.json())


def connected(org, name, user=None, group=None):
    project = Project.objects.create(organization=org, group=group, name=name)
    RepositoryConnection.objects.create(
        project=project,
        instance_id="example",
        remote_project_id=1,
        repository_path=name,
        web_url="https://example.invalid/" + name,
        allowed_refs=["main"],
        default_branch="main",
        verified_at=timezone.now(),
    )
    if user:
        Membership.objects.create(project=project, user=user, role="owner")
    return project


@pytest.fixture
def setup():
    org = Organization.objects.create(name="Demo")
    user = get_user_model().objects.create_user(username="owner")
    OrganizationMembership.objects.create(organization=org, user=user, role="owner")
    return org, user, client(user)


def index(api):
    response = api.get(folders)
    check_contract(response, "ProjectFolders")
    return {row["path"]: row["project_count"] for row in response.json()["results"]}


def test_gitlab_subgroups_counts_search_and_pagination_before_slicing(setup):
    org, user, api = setup
    for i in range(23):
        connected(org, f"team/payments/api/service-{i}", user)
    connected(org, "team/payments/ui", user)
    connected(org, "team/payments-other/service", user)
    plain = Project.objects.create(organization=org, name="Local/ZIP")
    Membership.objects.create(project=plain, user=user, role="owner")
    assert index(api) == {
        "team": 25,
        "team/payments": 24,
        "team/payments/api": 23,
        "team/payments-other": 1,
    }
    assert not ProjectPlacement.objects.exists() and not ProjectFolder.objects.exists()
    assert api.get(portfolio).data["total"] == 26
    assert api.get(portfolio, {"folder": ""}).data["total"] == 1
    parent = {"folder": "team/payments", "organization_id": org.id}
    direct = api.get(portfolio, parent)
    check_contract(direct, "Portfolio")
    assert direct.data["total"] == 1
    assert direct.data["results"][0]["project"]["folder_path"] == parent["folder"]
    for filters in [{"gate": "not_evaluated"}, {"q": "payments"}]:
        assert api.get(portfolio, {**parent, **filters}).data["total"] == 24
    assert api.get(portfolio, {**parent, "q": "service-22"}).data["total"] == 1
    child = {**parent, "folder": "team/payments/api"}
    first = api.get(portfolio, child).data
    assert first["next_page"] == 2 and len(first["results"]) == 20
    assert len(api.get(portfolio, {**child, "page": 2}).data["results"]) == 3
    assert api.get(portfolio, {"folder": "team"}).status_code == 400


def test_manual_moves_are_reversible_and_do_not_edit_gitlab_or_access_groups(setup):
    org, user, api = setup
    team = Group.objects.create(organization=org, name="Access")
    reader = get_user_model().objects.create_user(username="reader")
    GroupMembership.objects.create(group=team, user=reader, role="viewer")
    a = connected(org, "team/orders/api", user, team)
    b = connected(org, "team/web", user)
    initial = effective_access(reader, a)
    payload = {"organization_id": str(org.id), "path": "Платежи"}
    check_contract(api.post(folders, payload, format="json"), "FolderChange")
    child = {**payload, "path": "Платежи/Сервисы"}
    ids = {"project_ids": [str(a.id), str(b.id)]}
    result = api.post(folders, {**child, **ids}, format="json")
    assert result.status_code == 201 and result.data["count"] == 2
    assert index(api) == {"Платежи": 2, "Платежи/Сервисы": 2}
    assert index(client(reader)) == {"Платежи": 1, "Платежи/Сервисы": 1}
    assert api.delete(folders, payload, format="json").status_code == 400
    assert api.delete(folders, child, format="json").status_code == 400
    a.refresh_from_db()
    assert a.group_id == team.id and effective_access(reader, a) == initial
    assert a.name == a.repositoryconnection.repository_path == "team/orders/api"
    assert api.get(f"/api/v1/projects/{a.pk}").data["folder_path"] == child["path"]
    assert api.get("/api/v1/projects").data["results"][0]["folder_override"]
    move = {**payload, **ids, "path": ""}
    check_contract(api.post(folders + "/move", move, format="json"), "FolderChange")
    assert api.get(portfolio, {"folder": ""}).data["total"] == 2
    assert index(client(reader)) == {}
    assert api.delete(folders, child, format="json").status_code == 204
    assert api.delete(folders, payload, format="json").status_code == 204
    RepositoryConnection.objects.filter(project=a).update(repository_path="new/sub/api")
    assert index(api) == {}
    check_contract(
        api.post(folders + "/move", {**move, "path": None}, format="json"), "FolderChange"
    )
    assert index(api) == {"team": 1, "new": 1, "new/sub": 1}
    assert not ProjectPlacement.objects.exists()
    assert SystemAuditEvent.objects.filter(action="folder.moved_projects").count() == 2


def test_visibility_atomicity_and_cross_organization_isolation(setup):
    org, user, api = setup
    other = Organization.objects.create(name="Other")
    reader = get_user_model().objects.create_user(username="reader")
    own = connected(org, "one/client", user)
    hidden = connected(org, "private/team/project")
    foreign = connected(other, "one/service", user)
    Membership.objects.create(project=own, user=reader, role="viewer")
    assert index(client(reader)) == {"one": 1}
    args = {"organization_id": str(org.id), "path": "new"}
    assert client(reader).post(folders, args, format="json").status_code == 403
    assert api.get(portfolio, {"folder": "one", "organization_id": org.id}).data["total"] == 1
    for project in (hidden, foreign):
        body = {**args, "project_ids": [str(own.id), str(project.id)]}
        assert api.post(folders, body, format="json").status_code == 404
    Membership.objects.create(project=hidden, user=user, role="viewer")
    body = {**args, "project_ids": [str(own.id), str(hidden.id)]}
    assert api.post(folders, body, format="json").status_code == 403
    assert not ProjectFolder.objects.exists() and not ProjectPlacement.objects.exists()
    assert not SystemAuditEvent.objects.exists()
    assert api.get(f"/api/v1/projects/{own.id}").data["folder_path"] == "one"
    Membership.objects.filter(user=reader).delete()
    assert index(client(reader)) == {}


def test_create_inside_gitlab_folder_and_validate_paths(setup):
    org, user, api = setup
    connected(org, "team/accounts/backend", user)
    args = {"organization_id": str(org.id)}
    for path in ("", "/a", "a/", "a//b", "a/..", ".", "a\\b", "a\tb", "a" * 501):
        assert api.post(folders, {**args, "path": path}, format="json").status_code == 400
    assert api.post(folders, {**args, "path": "absent/sub"}, format="json").status_code == 404
    assert api.post(folders, {**args, "path": "team"}, format="json").status_code == 400
    project = {**args, "name": "web", "folder_path": "team/accounts"}
    created = api.post("/api/v1/projects", project, format="json")
    assert created.status_code == 201
    check_contract(created, "Project")
    assert created.data["folder_path"] == project["folder_path"]
    assert created.data["folder_override"] and created.data["gitlab_path"] is None
    assert index(api) == {"team": 2, "team/accounts": 2}
    failed = {**project, "name": "missing", "folder_path": "missing"}
    assert api.post("/api/v1/projects", failed, format="json").status_code == 404
    assert not Project.objects.filter(name="missing").exists()
    assert Group.objects.count() == 0


def test_automatic_refresh_and_same_named_paths_in_different_organizations(setup):
    org, _, _ = setup
    other = Organization.objects.create(name="Other")
    admin = get_user_model().objects.create_user(username="admin", is_superuser=True)
    api = client(admin)
    a = connected(org, "team/shared/api")
    b = connected(other, "team/shared/api")
    c = connected(org, "team/web")
    c.name = "Custom display name"
    c.save()
    response = api.get(folders)
    check_contract(response, "ProjectFolders")
    counts = {
        (r["organization_id"], r["path"]): r["project_count"] for r in response.data["results"]
    }
    assert counts == {
        (org.pk, "team"): 2,
        (org.pk, "team/shared"): 1,
        (other.pk, "team"): 1,
        (other.pk, "team/shared"): 1,
    }
    RepositoryConnection.objects.filter(project=a).update(repository_path="new/api")
    params = {"folder": "team/shared", "organization_id": org.pk}
    assert api.get(portfolio, params).data["total"] == 0
    response = api.get(portfolio, {**params, "organization_id": other.pk})
    assert [r["project"]["id"] for r in response.data["results"]] == [b.id]
    assert api.get(portfolio, {"folder": "", "q": "team/web"}).data["total"] == 1
    assert api.get(f"/api/v1/projects/{a.pk}").data["folder_path"] == "new"
    assert not ProjectPlacement.objects.exists()
    assert not ProjectFolder.objects.exists()


def test_empty_folders_invalid_selections_and_non_member_requests(setup):
    org, user, api = setup
    anon = APIClient()
    assert anon.get(folders).status_code in {401, 403}
    a = connected(org, "app/api", user)
    args = {"organization_id": str(org.id), "path": "Demo"}
    ids = {"project_ids": [str(a.id)]}
    assert api.post(folders, args, format="json").status_code == 201
    assert api.post(folders, args, format="json").status_code == 400
    move = folders + "/move"
    for invalid in ([], [str(a.id)] * 2, ["unknown"]):
        bad = {**args, "project_ids": invalid}
        assert api.post(move, bad, format="json").status_code == 400
    assert api.post(move, {**args, **ids, "path": "missing"}, format="json").status_code == 404
    assert api.post(move, {**args, **ids, "group_id": None}, format="json").status_code == 400
    assert not ProjectPlacement.objects.exists()
    assert api.delete(folders, {**args, "path": "app"}, format="json").status_code == 404
    viewer = get_user_model().objects.create_user(username="viewer")
    Membership.objects.create(project=a, user=viewer, role="viewer")
    assert index(client(viewer)) == {"app": 1}
    assert client(viewer).delete(folders, args, format="json").status_code == 403
    assert index(api) == {"Demo": 0, "app": 1}
