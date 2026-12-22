"""Default-deny, additive project permissions with bounded group inheritance."""

from django.db.models import Q
from django.http import Http404
from rest_framework.exceptions import PermissionDenied

from .models import Group, GroupMembership, Membership, OrganizationMembership, Project

VIEWER = frozenset({"project:read", "findings:read", "run:read", "report:read", "gate:read"})
DEVELOPER = VIEWER | {
    "gate:evaluate",
    "source:read",
    "artifact:raw:download",
    "scan:run:static",
    "logs:read",
    "finding:comment",
    "finding:issue",
    "finding:assign",
    "waiver:request",
    "runner:register",
}
ANALYST = DEVELOPER | {
    "finding:triage",
    "profile:edit",
    "scan:run:dast",
    "authprofile:use",
    "target:edit",
}
MAINTAINER = DEVELOPER | {
    "repository:merge",
    "release:publish",
    "project:edit",
    "membership:manage",
    "repository:edit",
    "profile:edit",
    "target:edit",
    "credential:write",
    "runner:admit",
    "scan:run:dast",
}
ROLES = {
    "viewer": VIEWER,
    "developer": DEVELOPER,
    "security_analyst": ANALYST,
    "maintainer": MAINTAINER,
    "owner": MAINTAINER | {"membership:owner", "project:archive"},
    "security_approver": VIEWER
    | {"waiver:approve", "gate:hold", "target:approve", "runner:admit:dast"},
    "group_owner": frozenset(),  # namespace administration does not imply source access
}


SYSTEM_PERMISSIONS = frozenset().union(*ROLES.values())


def is_system_admin(user):
    return bool(user.is_authenticated and user.is_active and user.is_superuser)


def group_ancestors(group):
    result, seen = [], set()
    while group is not None:
        if group.id in seen or len(seen) >= 32:
            raise PermissionDenied("Invalid group ancestry")
        seen.add(group.id)
        result.append(group.id)
        if group.parent_id and group.parent.organization_id != group.organization_id:
            raise PermissionDenied("Invalid organization ancestry")
        group = group.parent
    return result


def effective_access(user, project):
    if not user.is_authenticated or not user.is_active:
        return {"permissions": [], "sources": []}
    if is_system_admin(user):
        return {
            "permissions": sorted(SYSTEM_PERMISSIONS),
            "sources": [{"kind": "system", "id": str(user.pk), "role": "asoc_administrator"}],
        }
    sources = [
        {"kind": "project", "id": str(project.id), "role": role}
        for role in Membership.objects.filter(project=project, user=user).values_list(
            "role", flat=True
        )
    ]
    if project.group_id:
        ancestors = group_ancestors(project.group)
        for membership in GroupMembership.objects.filter(
            user=user, group_id__in=ancestors, group__organization_id=project.organization_id
        ):
            sources.append(
                {"kind": "group", "id": str(membership.group_id), "role": membership.role}
            )
    permissions = set()
    for source in sources:
        permissions.update(ROLES.get(source["role"], ()))
    return {"permissions": sorted(permissions), "sources": sources}


def has_permission(user, project, action):
    return action in effective_access(user, project)["permissions"]


def accessible_projects(user):
    if not user.is_authenticated or not user.is_active:
        return Project.objects.none()
    if is_system_admin(user):
        return Project.objects.all()
    readable_roles = [role for role, permissions in ROLES.items() if "project:read" in permissions]
    roots = list(
        GroupMembership.objects.filter(user=user, role__in=readable_roles).values_list(
            "group_id", flat=True
        )
    )
    groups = set(roots)
    frontier = groups.copy()
    for _ in range(32):
        children = (
            set(Group.objects.filter(parent_id__in=frontier).values_list("id", flat=True)) - groups
        )
        if not children:
            break
        groups.update(children)
        frontier = children
    return Project.objects.filter(
        Q(membership__user=user, membership__role__in=readable_roles) | Q(group_id__in=groups)
    ).distinct()


def authorize(user, project_id, action="read"):
    project = Project.objects.select_related("group").filter(id=project_id).first()
    if project is None:
        raise Http404
    access = effective_access(user, project)
    if "project:read" not in access["permissions"]:
        raise Http404
    if ("project:read" if action == "read" else action) not in access["permissions"]:
        raise PermissionDenied()
    return project


def can_run_all_static(user, project):
    """Organization ownership alone never confers access to a project's source."""
    return (
        user.is_authenticated
        and user.is_active
        and OrganizationMembership.objects.filter(
            user=user, organization_id=project.organization_id, role="owner"
        ).exists()
        and {"source:read", "scan:run:static"}.issubset(effective_access(user, project)["permissions"])
    )


def require_all_static(user, project):
    if not can_run_all_static(user, project):
        raise PermissionDenied("Нужны права владельца организации и доступ к запуску анализа проекта.")


def can_create_project(user, organization, group=None):
    if not user.is_authenticated or not user.is_active:
        return False
    if is_system_admin(user):
        return True
    if OrganizationMembership.objects.filter(
        user=user, organization=organization, role="owner"
    ).exists():
        return True
    if group is not None and group.organization_id == organization.id:
        return GroupMembership.objects.filter(
            user=user,
            group_id__in=group_ancestors(group),
            group__organization=organization,
            role="group_owner",
        ).exists()
    return False
