"""Portfolio-only folders. GitLab paths are read from the last verified connection."""

import uuid

from django.db import transaction
from django.db.models import Case, CharField, Count, F, Q, Value, When
from django.db.models.functions import Left, Length, Reverse, StrIndex
from django.http import Http404
from rest_framework import serializers
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import accessible_projects, can_create_project, has_permission, is_system_admin
from .models import Organization, Project, ProjectFolder, ProjectPlacement, SystemAuditEvent
from .project_services import organization_for
from .project_views import StrictInput


def with_folder(query):
    """Use exactly one effective path per project, before search and pagination."""
    repo = F("repositoryconnection__repository_path")
    automatic = Left(repo, Length(repo) - StrIndex(Reverse(repo), Value("/")))
    return query.annotate(
        folder_path=Case(
            When(
                projectplacement__folder__organization_id=F("organization_id"),
                then=F("projectplacement__folder__path"),
            ),
            When(projectplacement__isnull=False, then=Value("")),
            When(repositoryconnection__repository_path__contains="/", then=automatic),
            default=Value(""),
            output_field=CharField(),
        ),
        folder_override=Q(projectplacement__isnull=False),
        repository_name=repo,
    )


def in_folder(query, params, recursive):
    # An omitted folder preserves the original flat portfolio API.
    path = params.get("folder")
    if path is None:
        return query
    if not path:
        return query if recursive else query.filter(folder_path="")
    try:
        org_id = uuid.UUID(params.get("organization_id", ""))
    except ValueError:
        raise ValidationError("Укажите организацию папки.") from None
    validate_path(path)
    condition = Q(folder_path=path)
    if recursive:
        condition |= Q(folder_path__startswith=path + "/")
    return query.filter(condition, organization_id=org_id)


def validate_path(path):
    parts = path.split("/")
    if (
        len(path) > 500
        or any(not part or part.strip() != part or part in (".", "..") for part in parts)
        or "\\" in path
        or not path.isprintable()
    ):
        raise ValidationError("Недопустимый путь папки.")
    return path


def folder_index(user, organization=None):
    projects = accessible_projects(user)
    folders = ProjectFolder.objects.all()
    if organization:
        projects = projects.filter(organization=organization)
        folders = folders.filter(organization=organization)
    if not is_system_admin(user):
        # Empty manual folders are visible only to their organization administrators.
        folders = folders.filter(
            organization__organizationmembership__user=user,
            organization__organizationmembership__role="owner",
        )
    index = {}

    def add(org_id, org_name, path, count, *, gitlab=False, manual=False):
        prefix = ""
        for part in path.split("/"):
            prefix = f"{prefix}/{part}" if prefix else part
            entry = index.setdefault(
                (org_id, prefix),
                {
                    "organization_id": org_id,
                    "organization": org_name,
                    "path": prefix,
                    "project_count": 0,
                    "gitlab": False,
                    "manual": False,
                },
            )
            entry["project_count"] += count
            entry["gitlab"] |= gitlab
            entry["manual"] |= manual and prefix == path

    rows = (
        with_folder(projects)
        .exclude(folder_path="")
        .order_by()
        .values("organization_id", "organization__name", "folder_path", "folder_override")
        .annotate(total=Count("pk", distinct=True))
    )
    for row in rows:
        add(
            row["organization_id"],
            row["organization__name"],
            row["folder_path"],
            row["total"],
            gitlab=not row["folder_override"],
        )
    for org_id, org_name, path in folders.values_list(
        "organization_id", "organization__name", "path"
    ):
        add(org_id, org_name, path, 0, manual=True)
    return index


class FolderInput(StrictInput):
    organization_id = serializers.UUIDField()
    path = serializers.CharField(max_length=500, trim_whitespace=False, validators=[validate_path])


class CreateFolderInput(FolderInput):
    project_ids = serializers.ListField(
        child=serializers.UUIDField(), max_length=1000, default=list
    )


class MoveInput(CreateFolderInput):
    path = serializers.CharField(
        max_length=500,
        allow_null=True,
        allow_blank=True,
        trim_whitespace=False,
        validators=[validate_path],
    )
    project_ids = serializers.ListField(
        child=serializers.UUIDField(), min_length=1, max_length=1000
    )


def managed_organization(user, organization_id):
    org = organization_for(user, organization_id)
    if not can_create_project(user, org):
        raise PermissionDenied("Управлять папками может владелец организации.")
    # Serialize folder creation, placement and removal within one organization.
    return Organization.objects.select_for_update().get(pk=org.id)


def record(actor, org, action, path, ids=()):
    SystemAuditEvent.objects.create(
        actor=actor,
        action=action,
        resource=str(org.id),
        reason="Project portfolio organization",
        changes={"path": path, "project_ids": [str(pk) for pk in ids]},
    )


@transaction.atomic
def place_projects(actor, organization_id, path, project_ids, *, create=False):
    org = managed_organization(actor, organization_id)
    if path:
        validate_path(path)
        visible = folder_index(actor, org)
        if create:
            parent = path.rpartition("/")[0]
            if parent and (org.id, parent) not in visible:
                raise Http404
            if (org.id, path) in visible:
                raise ValidationError("Папка с таким названием уже существует.")
        elif (org.id, path) not in visible:
            raise Http404

    ids = set(project_ids)
    if len(ids) != len(project_ids):
        raise ValidationError("Проекты в запросе повторяются.")
    if ids:
        allowed = accessible_projects(actor).filter(organization=org, pk__in=ids)
        projects = list(
            Project.objects.select_for_update().filter(pk__in=allowed.values("pk")).order_by("pk")
        )
        if len(projects) != len(ids):
            raise Http404
        if not all(has_permission(actor, project, "project:edit") for project in projects):
            raise PermissionDenied("Нужно право редактирования каждого проекта.")

    if path is None:
        ProjectPlacement.objects.filter(project_id__in=ids).delete()
    else:
        folder = (
            ProjectFolder.objects.get_or_create(organization=org, path=path)[0] if path else None
        )
        ProjectPlacement.objects.bulk_create(
            [ProjectPlacement(project_id=pk, folder=folder) for pk in ids],
            update_conflicts=True,
            unique_fields=["project"],
            update_fields=["folder"],
        )
    record(actor, org, "folder.created" if create else "folder.moved_projects", path, project_ids)
    return {"organization_id": org.id, "path": path, "count": len(ids)}


class Folders(APIView):
    def get(self, request):
        rows = folder_index(request.user).values()
        return Response({"results": sorted(rows, key=lambda r: (r["path"], r["organization"]))})

    def post(self, request):
        payload = CreateFolderInput(data=request.data)
        payload.is_valid(raise_exception=True)
        return Response(
            place_projects(request.user, **payload.validated_data, create=True), status=201
        )

    @transaction.atomic
    def delete(self, request):
        payload = FolderInput(data=request.data)
        payload.is_valid(raise_exception=True)
        org = managed_organization(request.user, payload.validated_data["organization_id"])
        path = payload.validated_data["path"]
        folders = ProjectFolder.objects.filter(organization=org)
        folder = folders.filter(path=path).first()
        if not folder:
            raise Http404
        if (
            folders.filter(path__startswith=path + "/").exists()
            or with_folder(Project.objects.filter(organization=org))
            .filter(Q(folder_path=path) | Q(folder_path__startswith=path + "/"))
            .exists()
        ):
            raise ValidationError("Удалить можно только пустую папку без вложенных папок.")
        folder.delete()
        record(request.user, org, "folder.deleted", path)
        return Response(status=204)


class MoveProjects(APIView):
    def post(self, request):
        payload = MoveInput(data=request.data)
        payload.is_valid(raise_exception=True)
        return Response(place_projects(request.user, **payload.validated_data))
