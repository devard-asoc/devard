"""Administrative execution domains; workers pull only explicitly eligible work.

Pools route work, while the approved target gateway continues to enforce network scope.
Pool scope and policy assignments are immutable; create a new pool to expand them.
"""

from datetime import timedelta

from django.db import transaction
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework import serializers
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import authorize
from .environment_models import EnvironmentTemplate
from .models import Group, Project
from .runner_models import RunnerIdentity, RunnerPool
from .system_admin import ReasonInput, audit, require_admin


def project_ids(pool):
    if pool.scope == "instance":
        return Project.objects.values_list("id", flat=True)
    if pool.scope == "group":
        ids = {pool.group_id}
        while True:
            children = set(Group.objects.filter(parent_id__in=ids).values_list("id", flat=True))
            if children <= ids:
                break
            ids |= children
        return Project.objects.filter(group_id__in=ids).values_list("id", flat=True)
    return pool.projects.values_list("id", flat=True)


def permits(pool, project_id):
    return project_id in project_ids(pool)


def worker_projects(runner):
    return [runner.project_id]


def worker_permits(runner, project_id):
    return project_id in worker_projects(runner)


def in_flight(runner):
    from .dast_models import DastRun
    from .environment_models import EnvironmentOperation
    from .runner_models import RunnerAttemptBinding
    from .tracker_models import SonarSubmission

    now = timezone.now()
    return (
        RunnerAttemptBinding.objects.filter(
            runner=runner,
            attempt__status__in=["leased", "running", "collecting"],
            attempt__lease_expires_at__gt=now,
        ).count()
        + DastRun.objects.filter(runner=runner, status="running", deadline__gt=now).count()
        + EnvironmentOperation.objects.filter(
            runner=runner, status="running", deadline__gt=now
        ).count()
        + SonarSubmission.objects.filter(runner=runner, status="running", deadline__gt=now).count()
    )


def available(runner):
    from .runner_identities import usable

    return (
        usable(runner)
        and not runner.paused
        and not (runner.pool_id and runner.pool.paused)
        and in_flight(runner) < runner.max_concurrent
    )


def touch(runner):
    runner.last_seen_at = timezone.now()
    runner.save(update_fields=["last_seen_at"])


def environment_worker(env, runner):
    from .runner_identities import usable

    if not usable(runner) or not worker_permits(runner, env.target.project_id):
        return False
    if env.configuration.get("project_runners") and env.template.mode == "existing":
        return set(env.template.configuration["scanners"]) <= set(runner.scanners)
    if env.pool_id:
        return (
            runner.pool_id == env.pool_id and env.pool.templates.filter(pk=env.template_id).exists()
        )
    return env.runner_id == runner.id


def pool_data(pool, project=None):
    from .runner_identities import usable

    rows = list(pool.runners.select_related("created_by", "project", "pool"))
    online = [
        r
        for r in rows
        if usable(r)
        and not r.paused
        and ((r.last_seen_at and r.last_seen_at >= timezone.now() - timedelta(minutes=2)) or in_flight(r) > 0)
    ]
    return {
        "id": str(pool.id),
        "name": pool.name,
        "description": pool.description,
        "network_zone": pool.network_zone,
        "scope": pool.scope,
        "group_id": str(pool.group_id) if pool.group_id else None,
        "project_ids": [str(project.id)] if project else [str(i) for i in project_ids(pool)],
        "template_ids": [
            str(i)
            for i in pool.templates.filter(**({"project": project} if project else {})).values_list(
                "id", flat=True
            )
        ],
        "scanners": pool.scanners,
        "paused": pool.paused,
        "runner_count": len(rows),
        "online_count": len(online),
        "free_slots": 0
        if pool.paused
        else sum(max(0, r.max_concurrent - in_flight(r)) for r in online),
    }


class PoolInput(ReasonInput):
    name = serializers.CharField(max_length=100)
    description = serializers.CharField(max_length=2000, allow_blank=True, default="")
    network_zone = serializers.CharField(max_length=100)
    scope = serializers.ChoiceField(choices=["projects", "group", "instance"])
    group_id = serializers.UUIDField(required=False, allow_null=True)
    project_ids = serializers.ListField(child=serializers.UUIDField(), default=list)
    template_ids = serializers.ListField(child=serializers.UUIDField(), default=list)
    scanners = serializers.ListField(child=serializers.CharField(), allow_empty=False)

    def validate(self, data):
        from .runner_identities import SCANNERS

        if not set(data["scanners"]) <= SCANNERS:
            raise serializers.ValidationError("Неизвестный сканер")
        if data["scope"] == "projects" and not data["project_ids"]:
            raise serializers.ValidationError("Выберите хотя бы один проект")
        if data["scope"] == "group" and not Group.objects.filter(pk=data.get("group_id")).exists():
            raise serializers.ValidationError("Выберите группу")
        for field, model in [("project_ids", Project), ("template_ids", EnvironmentTemplate)]:
            if model.objects.filter(pk__in=data[field]).count() != len(set(data[field])):
                raise serializers.ValidationError("Объект области доступа не найден")
        return data


class Pools(APIView):
    http_method_names = ["get", "head", "options"]
    def get(self, request):
        require_admin(request.user)
        from .runner_identities import metadata

        return Response(
            {
                "results": [pool_data(p) for p in RunnerPool.objects.order_by("name")],
                "runners": [
                    metadata(r)
                    for r in RunnerIdentity.objects.select_related(
                        "created_by", "project", "pool"
                    ).order_by("name")
                ],
                "projects": list(Project.objects.values("id", "name")),
                "groups": list(Group.objects.values("id", "name")),
                "templates": list(
                    EnvironmentTemplate.objects.filter(mode="existing").values(
                        "id", "name", "project_id"
                    )
                ),
            }
        )

    @transaction.atomic
    def post(self, request):
        actor = require_admin(request.user)
        form = PoolInput(data=request.data)
        form.is_valid(raise_exception=True)
        data = dict(form.validated_data)
        why = data.pop("reason")
        projects, templates = data.pop("project_ids"), data.pop("template_ids")
        if data["scope"] != "group":
            data["group_id"] = None
        pool = RunnerPool.objects.create(created_by=actor, **data)
        pool.projects.set(projects if pool.scope == "projects" else [])
        for template in EnvironmentTemplate.objects.filter(pk__in=templates):
            if (
                template.mode != "existing"
                or not permits(pool, template.project_id)
                or not set(template.configuration["scanners"]) <= set(pool.scanners)
            ):
                raise serializers.ValidationError(
                    "Политика должна принадлежать области пула, использовать существующий стенд и поддерживаемые сканеры"
                )
        pool.templates.set(templates)
        audit(actor, "runner_pool.created", pool.id, why)
        return Response(pool_data(pool), status=201)


class PoolPause(APIView):
    @transaction.atomic
    def post(self, request, pool_id):
        actor = require_admin(request.user)

        class Input(ReasonInput):
            paused = serializers.BooleanField()

        form = Input(data=request.data)
        form.is_valid(raise_exception=True)
        pool = get_object_or_404(RunnerPool.objects.select_for_update(), pk=pool_id)
        pool.paused = form.validated_data["paused"]
        pool.save(update_fields=["paused"])
        audit(
            actor,
            "runner_pool.paused" if pool.paused else "runner_pool.resumed",
            pool.id,
            form.validated_data["reason"],
        )
        return Response(pool_data(pool))


class WorkerSettings(APIView):
    @transaction.atomic
    def post(self, request, runner_id):
        actor = require_admin(request.user)

        class Input(ReasonInput):
            pool_id = serializers.UUIDField(required=False, allow_null=True)
            paused = serializers.BooleanField(required=False)
            max_concurrent = serializers.IntegerField(min_value=1, max_value=32, required=False)

        form = Input(data=request.data)
        form.is_valid(raise_exception=True)
        data = form.validated_data
        row = get_object_or_404(RunnerIdentity.objects.select_for_update(), pk=runner_id)
        if row.admission == "unbound":
            raise serializers.ValidationError("Runner is not connected")
        if row.revoked_at:
            raise serializers.ValidationError("Исполнитель отозван; зарегистрируйте новый")
        if "pool_id" in data and data["pool_id"] != row.pool_id:
            from .environment_models import Environment

            if in_flight(row) or Environment.objects.filter(runner=row).exists():
                raise serializers.ValidationError(
                    "Исполнитель занят или закреплён за окружением. Зарегистрируйте отдельного исполнителя для пула."
                )
            pool = get_object_or_404(RunnerPool, pk=data["pool_id"]) if data["pool_id"] else None
            if pool and (
                not permits(pool, row.project_id) or not set(row.scanners) <= set(pool.scanners)
            ):
                raise serializers.ValidationError(
                    "Проект и сканеры исполнителя должны входить в область пула"
                )
            # Retain the original registrant for independent admission checks.
            row.pool = pool
        for field in ["paused", "max_concurrent"]:
            if field in data:
                setattr(row, field, data[field])
        row.save()
        audit(
            actor,
            "runner.settings",
            row.id,
            data["reason"],
            {k: str(v) for k, v in data.items() if k != "reason"},
        )
        from .runner_identities import metadata

        return Response(metadata(row))


class ProjectPools(APIView):
    def get(self, request, id):
        p = authorize(request.user, id, "run:read")
        return Response(
            {
                "results": [
                    pool_data(pool, p) for pool in RunnerPool.objects.all() if permits(pool, p.id)
                ]
            }
        )
