from rest_framework import serializers
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import (
    accessible_projects,
    authorize,
    can_create_project,
    effective_access,
    group_ancestors,
)
from .models import Group, GroupMembership, Membership, OrganizationMembership
from .project_services import (
    administered_group,
    create_group,
    eligible_users,
    grant_group_role,
    grant_role,
    organization_for,
    revoke_group_role,
    revoke_role,
    visible_organizations,
)


class StrictInput(serializers.Serializer):
    def to_internal_value(self, data):
        if not isinstance(data, dict) or set(data) - self.fields.keys():
            raise serializers.ValidationError(
                {"non_field_errors": ["Unknown fields or invalid request object"]}
            )
        return super().to_internal_value(data)


class ProjectInput(StrictInput):
    folder_path = serializers.CharField(max_length=500, required=False, trim_whitespace=False)
    technology_stack = serializers.CharField(max_length=200, required=False, allow_blank=True)
    team_name = serializers.CharField(max_length=200, required=False, allow_blank=True)
    name = serializers.CharField(max_length=200, allow_blank=False)
    organization_id = serializers.UUIDField()
    group_id = serializers.UUIDField(required=False, allow_null=True)


class GroupInput(StrictInput):
    name = serializers.CharField(max_length=200, allow_blank=False)
    parent_id = serializers.UUIDField(required=False, allow_null=True)


class RoleInput(StrictInput):
    user_id = serializers.IntegerField(min_value=1)
    role = serializers.ChoiceField(choices=Membership.Role.choices)


class Organizations(APIView):
    def get(self, request):
        owned = set(
            OrganizationMembership.objects.filter(user=request.user, role="owner").values_list(
                "organization_id", flat=True
            )
        )
        return Response(
            {
                "results": [
                    {
                        "id": org.id,
                        "name": org.name,
                        "can_create_project": can_create_project(request.user, org),
                        "can_run_all_static": org.id in owned,
                        "can_create_in_groups": GroupMembership.objects.filter(
                            user=request.user, group__organization=org, role="group_owner"
                        ).exists(),
                    }
                    for org in visible_organizations(request.user).order_by("id")[:100]
                ]
            }
        )


class GroupRoleInput(RoleInput):
    role = serializers.ChoiceField(choices=GroupMembership._meta.get_field("role").choices)


class GroupMembers(APIView):
    def get(self, request, group_id):
        group = administered_group(request.user, group_id)
        return Response(
            {
                "results": [
                    {"id": m.id, "user_id": m.user_id, "username": m.user.username, "role": m.role}
                    for m in GroupMembership.objects.filter(group=group)
                    .select_related("user")
                    .order_by("id")
                ],
                "candidates": list(
                    eligible_users(group.organization_id, request.user)
                    .order_by("username")
                    .values("id", "username")[:200]
                ),
            }
        )

    def post(self, request, group_id):
        payload = GroupRoleInput(data=request.data)
        payload.is_valid(raise_exception=True)
        membership = grant_group_role(request.user, group_id, **payload.validated_data)
        return Response(
            {"id": membership.id, "user_id": membership.user_id, "role": membership.role},
            status=201,
        )


class GroupMemberDelete(APIView):
    def delete(self, request, group_id, membership_id):
        revoke_group_role(request.user, group_id, membership_id)
        return Response(status=204)


class Groups(APIView):
    def get(self, request, organization_id):
        organization = organization_for(request.user, organization_id)
        query = Group.objects.filter(organization=organization)
        if not can_create_project(request.user, organization):
            assigned = set(
                GroupMembership.objects.filter(
                    user=request.user, group__organization=organization
                ).values_list("group_id", flat=True)
            )
            visible = assigned.copy()
            for project in accessible_projects(request.user).filter(
                organization=organization, group__isnull=False
            ):
                visible.update(group_ancestors(project.group))
            # Include descendants administered by namespace owners.
            frontier = assigned.copy()
            for _ in range(32):
                children = (
                    set(query.filter(parent_id__in=frontier).values_list("id", flat=True)) - visible
                )
                if not children:
                    break
                visible.update(children)
                frontier = children
            query = query.filter(id__in=visible)
        return Response(
            {
                "results": [
                    {
                        "id": group.id,
                        "name": group.name,
                        "parent_id": group.parent_id,
                        "can_create_project": can_create_project(request.user, organization, group),
                    }
                    for group in query.order_by("name", "id")[:200]
                ]
            }
        )

    def post(self, request, organization_id):
        payload = GroupInput(data=request.data)
        payload.is_valid(raise_exception=True)
        group = create_group(request.user, organization_id, **payload.validated_data)
        return Response(
            {"id": group.id, "name": group.name, "parent_id": group.parent_id}, status=201
        )


class ProjectDetail(APIView):
    def get(self, request, project_id):
        from .views import project_metadata

        project = authorize(request.user, project_id)
        return Response(project_metadata(request.user, project))


class Permissions(APIView):
    def get(self, request, project_id):
        return Response(effective_access(request.user, authorize(request.user, project_id)))


class Members(APIView):
    def get(self, request, project_id):
        project = authorize(request.user, project_id, "membership:manage")
        members = Membership.objects.filter(project=project).select_related("user").order_by("id")
        return Response(
            {
                "results": [
                    {"id": m.id, "user_id": m.user_id, "username": m.user.username, "role": m.role}
                    for m in members
                ],
                "candidates": list(
                    eligible_users(project.organization_id, request.user)
                    .order_by("username")
                    .values("id", "username")[:200]
                ),
            }
        )

    def post(self, request, project_id):
        payload = RoleInput(data=request.data)
        payload.is_valid(raise_exception=True)
        membership = grant_role(request.user, project_id, **payload.validated_data)
        return Response(
            {"id": membership.id, "user_id": membership.user_id, "role": membership.role},
            status=201,
        )


class MemberDelete(APIView):
    def delete(self, request, project_id, membership_id):
        revoke_role(request.user, project_id, membership_id)
        return Response(status=204)
