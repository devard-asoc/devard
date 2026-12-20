"""Short-lived, one-use runner enrollment. Scope is chosen by a human, never by a worker."""

import re
import secrets
from datetime import timedelta

from django.db import transaction
from django.utils import timezone
from rest_framework import serializers
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import authorize, has_permission
from .models import AuditEvent, Project
from .project_views import StrictInput
from .runner_identities import RunnerInput, digest, metadata, record_registration
from .runner_models import RunnerEnrollment

PATTERN = re.compile(r"^devard_enroll_[A-Za-z0-9_-]{43}$")


class EnrollmentInput(RunnerInput):
    pool_id = serializers.UUIDField(required=False)


class Enrollments(APIView):
    def get(self, request, id):
        project = authorize(request.user, id, "runner:register")
        rows = RunnerEnrollment.objects.filter(project_id=id).order_by("-created_at")[:100]
        if not has_permission(request.user, project, "runner:admit"):
            rows = RunnerEnrollment.objects.filter(project_id=id, created_by=request.user).order_by(
                "-created_at"
            )[:100]
        return Response(
            {
                "results": [
                    {
                        "id": r.id,
                        "name": r.name,
                        "scanners": r.scanners,
                        "expires_at": r.expires_at,
                        "consumed_at": r.consumed_at,
                        "revoked_at": r.revoked_at,
                    }
                    for r in rows
                ]
            }
        )

    def post(self, request, id):
        authorize(request.user, id, "runner:register")
        data = EnrollmentInput(data=request.data)
        data.is_valid(raise_exception=True)
        if data.validated_data.get("pool_id"):
            raise serializers.ValidationError(
                "Register an executor within its project; shared pools are no longer supported"
            )
        raw = "devard_enroll_" + secrets.token_urlsafe(32)
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=id)
            authorize(request.user, id, "runner:register")
            row = RunnerEnrollment.objects.create(
                project_id=id,
                created_by=request.user,
                token_sha256=digest(raw),
                expires_at=timezone.now() + timedelta(minutes=15),
                **data.validated_data,
            )
            AuditEvent.objects.create(
                project_id=id,
                actor=request.user,
                action="runner.enrollment_issued",
                resource_id=row.id,
            )
        response = Response({"id": row.id, "token": raw, "expires_at": row.expires_at}, status=201)
        response["Cache-Control"] = "no-store"
        return response


class CancelEnrollment(APIView):
    def post(self, request, id, enrollment_id):
        project = authorize(request.user, id, "runner:register")
        if request.data:
            raise serializers.ValidationError("No fields accepted")
        from django.http import Http404

        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=id)
            authorize(request.user, id, "runner:register")
            row = (
                RunnerEnrollment.objects.select_for_update()
                .filter(id=enrollment_id, project_id=id)
                .first()
            )
            if row is None:
                raise Http404
            if row.created_by_id != request.user.id and not has_permission(
                request.user, project, "runner:admit"
            ):
                from rest_framework.exceptions import PermissionDenied

                raise PermissionDenied("Only your own registration tokens may be revoked")
            if row.pool_id:
                from .system_admin import require_admin

                require_admin(request.user)
            if row.revoked_at is None:
                row.revoked_at = timezone.now()
                row.save(update_fields=["revoked_at"])
                AuditEvent.objects.create(
                    project_id=id,
                    actor=request.user,
                    action="runner.enrollment_revoked",
                    resource_id=row.id,
                )
        return Response({"revoked": True})


class ExchangeInput(StrictInput):
    # Token is sent in Authorization, not a URL or an audit payload.
    pass


class Exchange(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        data = ExchangeInput(data=request.data)
        data.is_valid(raise_exception=True)
        header = request.headers.get("Authorization", "")
        raw = header.removeprefix("Bearer ")
        if not header.startswith("Bearer ") or not PATTERN.fullmatch(raw):
            raise AuthenticationFailed("Invalid or expired enrollment")
        initial = RunnerEnrollment.objects.filter(token_sha256=digest(raw)).first()
        if initial is None:
            raise AuthenticationFailed("Invalid or expired enrollment")
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=initial.project_id)
            row = (
                RunnerEnrollment.objects.select_for_update()
                .select_related("project", "created_by")
                .get(id=initial.id)
            )
            if (
                row.consumed_at
                or row.revoked_at
                or row.expires_at <= timezone.now()
                or not has_permission(row.created_by, row.project, "runner:register")
            ):
                raise AuthenticationFailed("Invalid or expired enrollment")
            raw_identity = "asoc_runner_" + secrets.token_urlsafe(32)
            runner = record_registration(
                project_id=row.project_id,
                created_by=row.created_by,
                name=row.name,
                scanners=row.scanners,
                token_sha256=digest(raw_identity),
                admission="pending",
                last_seen_at=timezone.now(),
            )
            if row.pool_id:
                from .runner_pools import permits
                from .system_admin import require_admin

                require_admin(row.created_by)
                if not permits(row.pool, row.project_id):
                    raise AuthenticationFailed("Pool scope changed")
                runner.pool = row.pool
                runner.save(update_fields=["pool"])
            row.consumed_at = timezone.now()
            row.save(update_fields=["consumed_at"])
            AuditEvent.objects.create(
                project=row.project,
                actor=row.created_by,
                action="runner.enrollment_consumed",
                resource_id=row.id,
            )
        response = Response({"runner": metadata(runner), "token": raw_identity}, status=201)
        response["Cache-Control"] = "no-store"
        return response
