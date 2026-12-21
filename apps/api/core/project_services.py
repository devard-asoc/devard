"""Authorized namespace/project administration; no infrastructure-admin shortcut."""

from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError as ModelValidationError
from django.db import transaction
from django.db.models import Q
from django.http import Http404
from rest_framework.exceptions import PermissionDenied, ValidationError

from .authorization import authorize, can_create_project, is_system_admin
from .models import (
    AuditEvent,
    Group,
    GroupAccessEvent,
    GroupMembership,
    Membership,
    Organization,
    Project,
)


def visible_organizations(user):
    if is_system_admin(user):
        return Organization.objects.all()
    return Organization.objects.filter(
        Q(organizationmembership__user=user)
        | Q(project__membership__user=user)
        | Q(group__groupmembership__user=user)
    ).distinct()


def organization_for(user, organization_id):
    organization = visible_organizations(user).filter(id=organization_id).first()
    if organization is None:
        raise Http404
    return organization


def group_for(organization, group_id):
    if group_id is None:
        return None
    group = Group.objects.filter(id=group_id, organization=organization).first()
    if group is None:
        raise Http404
    return group


@transaction.atomic
def create_project(
    user, organization_id, name, group_id=None, technology_stack="", team_name="", folder_path=None
):
    organization = organization_for(user, organization_id)
    group = group_for(organization, group_id)
    if not can_create_project(user, organization, group):
        raise PermissionDenied("project:create required in this namespace")
    project = Project.objects.create(
        organization=organization,
        group=group,
        name=name,
        technology_stack=technology_stack,
        team_name=team_name,
    )
    Membership.objects.create(project=project, user=user, role=Membership.Role.OWNER)
    if folder_path:
        from .project_folders import place_projects

        place_projects(user, organization.id, folder_path, [project.id])
    from .runner_identities import reserve_project_runners

    reserve_project_runners(project, user)
    AuditEvent.objects.create(
        project=project, actor=user, action="project.created", resource_id=project.id
    )
    return project


@transaction.atomic
def create_group(user, organization_id, name, parent_id=None):
    organization = organization_for(user, organization_id)
    parent = group_for(organization, parent_id)
    if not can_create_project(user, organization, parent):
        raise PermissionDenied("Namespace owner required")
    try:
        group = Group.objects.create(organization=organization, parent=parent, name=name)
    except ModelValidationError as error:
        raise ValidationError(error.messages) from error
    GroupMembership.objects.create(group=group, user=user, role="group_owner")
    return group


def eligible_users(organization_id, actor=None):
    if actor is not None and is_system_admin(actor):
        return get_user_model().objects.filter(is_active=True)
    return (
        get_user_model()
        .objects.filter(is_active=True)
        .filter(
            Q(organizationmembership__organization_id=organization_id)
            | Q(membership__project__organization_id=organization_id)
            | Q(groupmembership__group__organization_id=organization_id)
        )
        .distinct()
    )


def administered_group(actor, group_id, *, lock=False):
    query = Group.objects.select_for_update() if lock else Group.objects.all()
    group = query.filter(id=group_id).first()
    if group is None or not can_create_project(actor, group.organization, group):
        raise Http404
    return group


@transaction.atomic
def grant_group_role(actor, group_id, user_id, role):
    group = administered_group(actor, group_id, lock=True)
    if role not in {*Membership.Role.values, "group_owner"}:
        raise ValidationError("Unknown role")
    if role == "security_approver" and actor.id == user_id:
        raise PermissionDenied("Cannot grant yourself independent approval authority")
    user = eligible_users(group.organization_id, actor).filter(id=user_id).first()
    if user is None:
        raise Http404
    membership, created = GroupMembership.objects.get_or_create(group=group, user=user, role=role)
    if created:
        GroupAccessEvent.objects.create(
            group=group, actor=actor, subject=user, role=role, action="role.granted"
        )
    return membership


@transaction.atomic
def revoke_group_role(actor, group_id, membership_id):
    group = administered_group(actor, group_id, lock=True)
    membership = GroupMembership.objects.filter(group=group, id=membership_id).first()
    if membership is None:
        raise Http404
    if (
        membership.role == "group_owner"
        and not GroupMembership.objects.filter(group=group, role="group_owner")
        .exclude(id=membership.id)
        .exists()
    ):
        raise ValidationError("Cannot remove the last direct Group Owner")
    GroupAccessEvent.objects.create(
        group=group,
        actor=actor,
        subject=membership.user,
        role=membership.role,
        action="role.revoked",
    )
    membership.delete()


@transaction.atomic
def grant_role(actor, project_id, user_id, role):
    authorize(actor, project_id, "membership:manage")
    project = Project.objects.select_for_update().get(id=project_id)
    authorize(actor, project_id, "membership:manage")
    from .authorization import has_permission

    if role not in Membership.Role.values:
        raise ValidationError("Unknown role")
    if role not in {"viewer", "developer", "security_analyst"} and not has_permission(
        actor, project, "membership:owner"
    ):
        raise PermissionDenied("Only Owner can assign this role")
    if role == "security_approver" and user_id == actor.id:
        raise PermissionDenied("Cannot grant yourself independent approval authority")
    user = eligible_users(project.organization_id, actor).filter(id=user_id).first()
    if user is None:
        raise Http404
    membership, created = Membership.objects.get_or_create(project=project, user=user, role=role)
    if created:
        AuditEvent.objects.create(
            project=project, actor=actor, action="membership.granted", resource_id=project.id
        )
    return membership


@transaction.atomic
def revoke_role(actor, project_id, membership_id):
    authorize(actor, project_id, "membership:manage")
    project = Project.objects.select_for_update().get(id=project_id)
    authorize(actor, project_id, "membership:manage")
    membership = Membership.objects.filter(id=membership_id, project=project).first()
    if membership is None:
        raise Http404
    from .authorization import has_permission

    if membership.role not in {"viewer", "developer", "security_analyst"} and not has_permission(
        actor, project, "membership:owner"
    ):
        raise PermissionDenied()
    if (
        membership.role == "owner"
        and Membership.objects.filter(project=project, role="owner").count() <= 1
    ):
        raise ValidationError("Cannot remove the last direct project Owner")
    membership.delete()
    AuditEvent.objects.create(
        project=project, actor=actor, action="membership.revoked", resource_id=project.id
    )
