"""Project-scoped worker enrollment, immediate rotation/revocation and safe metadata."""

import hashlib
import re
import secrets

from django.contrib.auth.hashers import make_password
from django.db import transaction
from django.http import Http404
from django.utils import timezone
from rest_framework import serializers
from rest_framework.exceptions import AuthenticationFailed, PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import authorize, has_permission
from .models import AuditEvent, Project
from .project_views import StrictInput
from .runner_models import RunnerIdentity

SCANNERS = {
    "semgrep",
    "gitleaks",
    "syft",
    "grype",
    "trivy",
    "osv",
    "checkov",
    "nuclei",
    "zap",
    "nikto",
    "sonar",
    "codeql",
}
TOKEN = re.compile(r"^asoc_runner_[A-Za-z0-9_-]{43}$")
ACTIONS = ("credential:write", "source:read", "scan:run:static")
DAST = {"nuclei", "zap", "nikto"}
STATIC = SCANNERS - DAST - {"sonar"}


def reserve_project_runners(project, creator):
    """Called once inside project creation. No worker credentials exist at this point."""
    for name, scanners in (("Static Runner", STATIC), ("DAST Runner", DAST)):
        row = RunnerIdentity.objects.create(
            project=project,
            created_by=creator,
            name=name,
            scanners=sorted(scanners),
            admission="unbound",
            token_sha256=make_password(None),
        )
        AuditEvent.objects.create(
            project=project, actor=creator, action="runner.reserved", resource_id=row.id
        )


def record_registration(*, project_id, created_by, scanners, **fields):
    """Both existing registration paths hold the project lock before binding a worker."""
    for family in (STATIC, DAST):
        if scanners and set(scanners) <= family:
            slot = (
                RunnerIdentity.objects.select_for_update()
                .filter(
                    project_id=project_id,
                    admission="unbound",
                    revoked_at=None,
                    scanners=sorted(family),
                )
                .first()
            )
            if slot is not None:
                slot.created_by = created_by
                slot.scanners = scanners
                for key, value in fields.items():
                    setattr(slot, key, value)
                slot.save()
                return slot
    return RunnerIdentity.objects.create(
        project_id=project_id, created_by=created_by, scanners=scanners, **fields
    )


def can_decide(user, row):
    if DAST.intersection(row.scanners):
        return (
            user.pk != row.created_by_id
            and has_permission(user, row.project, "runner:admit:dast")
            and (set(row.scanners) <= DAST or has_permission(user, row.project, "runner:admit"))
        )
    return has_permission(user, row.project, "runner:admit")


def admission_state(row):
    # Previously self-approved DAST identities require an independent review.
    if row.admission == "approved" and DAST.intersection(row.scanners):
        if not row.admitted_by_id or not can_decide(row.admitted_by, row):
            return "pending"
    return row.admission


def manager(user, project):
    p = authorize(user, project)
    for action in ACTIONS:
        authorize(user, project, action)
    return p


def identity_current(row):
    return (
        row is not None
        and row.admission != "unbound"
        and row.revoked_at is None
        and has_permission(row.created_by, row.project, "runner:register")
    )


def usable(row):
    return (
        identity_current(row)
        and row.admission == "approved"
        and row.admitted_by_id is not None
        and can_decide(row.admitted_by, row)
    )


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def authenticate(token, *, lock=False, pending=False):
    if not isinstance(token, str) or not TOKEN.fullmatch(token):
        raise AuthenticationFailed("Invalid runner identity")
    query = RunnerIdentity.objects.select_related("project", "created_by")
    row = query.filter(token_sha256=digest(token)).first()
    if row is None:
        raise AuthenticationFailed("Invalid runner identity")
    if lock:
        Project.objects.select_for_update(no_key=True).get(id=row.project_id)
        row = (
            RunnerIdentity.objects.select_for_update(of=("self",))
            .select_related("project", "created_by")
            .get(id=row.id)
        )
    if row.token_sha256 != digest(token) or not (identity_current(row) if pending else usable(row)):
        raise AuthenticationFailed("Runner identity revoked or authority changed")
    return row


def invalidate_attempts(runner, diagnostic):
    from . import execution
    from .runner_models import RunnerAttemptBinding

    ids = RunnerAttemptBinding.objects.filter(
        runner=runner, attempt__status__in=execution.ACTIVE_ATTEMPTS
    ).values_list("attempt_id", flat=True)
    invalidate_ids(list(ids), diagnostic)

    from .tracker_models import SonarSubmission

    SonarSubmission.objects.filter(runner=runner, status="running").update(
        status="interrupted", finished_at=timezone.now()
    )

    from .environment_models import EnvironmentOperation

    EnvironmentOperation.objects.filter(runner=runner, status="running").update(
        status="failed", finished_at=timezone.now()
    )
    from .dast_models import DastRun

    DastRun.objects.filter(runner=runner, status="running").update(
        status="failed", coverage="partial", diagnostic_code=diagnostic, finished_at=timezone.now()
    )


def invalidate_ids(ids, diagnostic):
    """Caller holds Project lock, then identity when present. Never strand old leases."""
    from . import execution
    from .models import OutboxEvent

    for attempt_id in ids:
        attempt, run = execution.locked_attempt(attempt_id)
        if attempt.status not in execution.ACTIVE_ATTEMPTS or run.status in execution.TERMINAL:
            continue
        attempt.status = "failed"
        attempt.diagnostic_code = diagnostic
        attempt.finished_at = timezone.now()
        attempt.save(update_fields=["status", "diagnostic_code", "finished_at"])
        retry = attempt.attempt_number < attempt.job.max_attempts
        attempt.job.fencing_token += 1
        attempt.job.status = "queued" if retry else "failed"
        attempt.job.coverage = "unknown" if retry else "error"
        attempt.job.save(update_fields=["fencing_token", "status", "coverage"])
        OutboxEvent.objects.create(
            run=run,
            kind="job.attempt",
            payload={
                "job_id": str(attempt.job_id),
                "attempt_id": str(attempt.id),
                "status": "failed",
                "diagnostic_code": diagnostic,
            },
        )
        execution.aggregate_run(run)


def metadata(row, actor=None):
    from .runner_pools import in_flight

    state = admission_state(row)
    return {
        "id": row.id,
        "project_id": row.project_id,
        "name": row.name,
        "revision": row.revision,
        "scanners": row.scanners,
        "created_at": row.created_at,
        "created_by": row.created_by.username,
        "last_seen_at": row.last_seen_at,
        "revoked_at": row.revoked_at,
        "usable": usable(row),
        "admission": state,
        "requires_security_approval": bool(DAST.intersection(row.scanners)),
        "can_decide": bool(
            actor and state == "pending" and identity_current(row) and can_decide(actor, row)
        ),
        "admitted_by": row.admitted_by.username if row.admitted_by_id else None,
        "admitted_at": row.admitted_at,
        "admission_reason": row.admission_reason,
        "pool_id": str(row.pool_id) if row.pool_id else None,
        "paused": row.paused,
        "max_concurrent": row.max_concurrent,
        "active_jobs": 0 if state == "unbound" else in_flight(row),
    }


class RunnerInput(StrictInput):
    name = serializers.CharField(min_length=1, max_length=100)
    scanners = serializers.ListField(
        child=serializers.ChoiceField(choices=sorted(SCANNERS)),
        min_length=1,
        max_length=len(SCANNERS),
    )

    def validate_scanners(self, value):
        if len(set(value)) != len(value):
            raise serializers.ValidationError("Duplicate scanner capability")
        if DAST.intersection(value) and not set(value) <= DAST:
            raise serializers.ValidationError("DAST requires a separate registration")
        return sorted(value)


class Runners(APIView):
    def get(self, request, id):
        p = authorize(request.user, id, "run:read")
        return Response(
            {
                "results": [
                    metadata(r, request.user)
                    for r in RunnerIdentity.objects.filter(project=p)
                    .select_related("project", "created_by", "admitted_by")
                    .order_by("-created_at")
                ],
                "can_register": has_permission(request.user, p, "runner:register"),
                "can_manage": all(has_permission(request.user, p, a) for a in ACTIONS),
            }
        )

    def post(self, request, id):
        manager(request.user, id)
        data = RunnerInput(data=request.data)
        data.is_valid(raise_exception=True)
        raw = "asoc_runner_" + secrets.token_urlsafe(32)
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=id)
            manager(request.user, id)
            from . import execution
            from .models import JobAttempt

            legacy = JobAttempt.objects.filter(
                job__run__project_id=id,
                status__in=execution.ACTIVE_ATTEMPTS,
                runnerattemptbinding__isnull=True,
            ).values_list("id", flat=True)
            invalidate_ids(list(legacy), "runner_enrollment_required")
            dynamic = bool(DAST.intersection(data.validated_data["scanners"]))
            row = record_registration(
                project_id=id,
                created_by=request.user,
                token_sha256=digest(raw),
                admission="pending" if dynamic else "approved",
                admitted_by=None if dynamic else request.user,
                admitted_at=None if dynamic else timezone.now(),
                admission_reason=""
                if dynamic
                else "Direct registration by project credential manager",
                **data.validated_data,
            )
            AuditEvent.objects.create(
                project_id=id, actor=request.user, action="runner.enrolled", resource_id=row.id
            )
        response = Response({"runner": metadata(row), "token": raw}, status=201)
        response["Cache-Control"] = "no-store"
        return response


class Rotate(APIView):
    def post(self, request, id, runner_id):
        manager(request.user, id)
        if request.data:
            raise serializers.ValidationError("No fields accepted")
        raw = "asoc_runner_" + secrets.token_urlsafe(32)
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=id)
            manager(request.user, id)
            row = (
                RunnerIdentity.objects.select_for_update()
                .filter(id=runner_id, project_id=id)
                .first()
            )
            if row is None:
                raise Http404
            if row.pool_id:
                from .system_admin import require_admin

                require_admin(request.user)
            if row.revoked_at is not None:
                raise serializers.ValidationError("Revoked runners cannot be reactivated")
            if row.admission == "unbound":
                raise serializers.ValidationError(
                    "Unbound registration has no credential to rotate"
                )
            if row.admission == "rejected":
                raise serializers.ValidationError("Rejected registration cannot be rotated")
            invalidate_attempts(row, "runner_credential_rotated")
            row.token_sha256 = digest(raw)
            row.revision += 1
            row.created_by = request.user
            if DAST.intersection(row.scanners):
                row.admission = "pending"
                row.admitted_by = row.admitted_at = None
                row.admission_reason = ""
            row.save()
            AuditEvent.objects.create(
                project_id=id, actor=request.user, action="runner.rotated", resource_id=row.id
            )
        response = Response({"runner": metadata(row), "token": raw})
        response["Cache-Control"] = "no-store"
        return response


class Revoke(APIView):
    def post(self, request, id, runner_id):
        manager(request.user, id)
        if request.data:
            raise serializers.ValidationError("No fields accepted")
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=id)
            manager(request.user, id)
            row = (
                RunnerIdentity.objects.select_for_update()
                .filter(id=runner_id, project_id=id)
                .first()
            )
            if row is None:
                raise Http404
            if row.pool_id:
                from .system_admin import require_admin

                require_admin(request.user)
            if row.revoked_at is None:
                invalidate_attempts(row, "runner_identity_revoked")
                row.revoked_at = timezone.now()
                row.revision += 1
                row.save(update_fields=["revoked_at", "revision"])
                AuditEvent.objects.create(
                    project_id=id, actor=request.user, action="runner.revoked", resource_id=row.id
                )
        return Response(metadata(row))


class Admission(APIView):
    def post(self, request, id, runner_id):
        authorize(request.user, id, "run:read")
        action = request.data.get("action")
        reason = request.data.get("reason", "")
        if (
            set(request.data) != {"action", "reason"}
            or action not in {"approve", "reject"}
            or not isinstance(reason, str)
            or not 3 <= len(reason.strip()) <= 2000
        ):
            raise serializers.ValidationError(
                "Choose approve or reject and provide a reason (3–2000 characters)"
            )
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=id)
            authorize(request.user, id, "run:read")
            row = (
                RunnerIdentity.objects.select_for_update()
                .filter(id=runner_id, project_id=id)
                .first()
            )
            if row is None:
                raise Http404
            if not can_decide(request.user, row):
                raise PermissionDenied("Independent project approval authority required")
            if row.revoked_at or admission_state(row) != "pending":
                raise serializers.ValidationError("Runner already decided or revoked")
            if not identity_current(row):
                raise serializers.ValidationError("Registration authority changed")
            row.admission = "approved" if action == "approve" else "rejected"
            row.admitted_by = request.user
            row.admitted_at = timezone.now()
            row.admission_reason = reason.strip()
            row.save(update_fields=["admission", "admitted_by", "admitted_at", "admission_reason"])
            AuditEvent.objects.create(
                project_id=id,
                actor=request.user,
                action="runner." + row.admission,
                resource_id=row.id,
            )
        return Response(metadata(row))


class Connection(APIView):
    """Pending identities may announce presence, but receive no work or project data."""

    authentication_classes = []
    permission_classes = [__import__("rest_framework.permissions", fromlist=["AllowAny"]).AllowAny]

    def post(self, request):
        if request.data:
            raise serializers.ValidationError("No fields accepted")
        with transaction.atomic():
            row = authenticate(
                request.headers.get("Authorization", "").removeprefix("Bearer "),
                lock=True,
                pending=True,
            )
            from .runner_pools import touch

            touch(row)
            response = Response(
                {"admission": admission_state(row), "ready": usable(row) and not row.paused}
            )
            response["Cache-Control"] = "no-store"
            return response
