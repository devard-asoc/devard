"""Organization-wide queue admission and paged, live progress for its initiator."""

from datetime import timedelta

from django.db import transaction
from django.db.models import Case, CharField, Count, F, OuterRef, Q, Subquery, Value, When
from django.utils import timezone
from rest_framework import serializers
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import accessible_projects
from .execution import TERMINAL
from .models import OrganizationScanBatch, OrganizationScanProject, SourceImport
from .organization_scans import owner_membership
from .project_views import StrictInput
from .services import STATIC_SCANNERS
from .tracker_models import SonarSubmission

PAGE_SIZE = 50
FAILURES = {"failed", "cancelled", "timed_out"}


def batches(user, organization_id):
    return OrganizationScanBatch.objects.filter(
        organization_id=organization_id, created_by=user
    ).order_by("-created_at", "-id")


@transaction.atomic
def start_batch(user, organization_id, key):
    # Serialize concurrent clicks/tabs for this owner, never hold a lock over GitLab I/O.
    if not owner_membership(user, organization_id).select_for_update(of=("self",)).first():
        raise PermissionDenied()
    previous = batches(user, organization_id)
    replay = previous.filter(idempotency_key=key).first()
    if replay:
        return replay
    latest = previous.first()
    if latest and batch_counts(*_scope(latest, user))["status"] == "running":
        return latest

    batch = OrganizationScanBatch.objects.create(
        organization_id=organization_id, created_by=user, idempotency_key=key
    )
    # This is a snapshot of the full project scope, independent of portfolio filters.
    projects = (
        accessible_projects(user)
        .filter(organization_id=organization_id)
        .values_list("id", "repositoryconnection__id", "repositoryconnection__revision")
    )
    OrganizationScanProject.objects.bulk_create(
        [
            OrganizationScanProject(
                batch=batch,
                project_id=project_id,
                connection_id=connection_id,
                connection_revision=revision,
            )
            for project_id, connection_id, revision in projects
        ],
        batch_size=500,
    )
    return batch


def _scope(batch, user):
    visible = accessible_projects(user).filter(organization_id=batch.organization_id)
    projects = batch.projects.filter(project__in=visible)
    imports = SourceImport.objects.filter(batch_project__in=projects)
    return projects, imports


def _progress(imports):
    # The owner submission is created in the run transaction, before any manual retries.
    # Treat overdue jobs just as the Sonar reaper would, even if no runner is polling.
    now = timezone.now()
    sonar = (
        SonarSubmission.objects.filter(run_id=OuterRef("run_id"))
        .order_by("created_at", "id")
        .annotate(
            state=Case(
                When(status="running", deadline__lte=now, then=Value("interrupted")),
                When(
                    status="queued", created_at__lt=now - timedelta(hours=1), then=Value("expired")
                ),
                default=F("status"),
            )
        )
        .values("state")[:1]
    )
    scheduled = [{"scanner": scanner, "status": "scheduled"} for scanner in STATIC_SCANNERS]
    # A later manual submission must never reopen a batch whose plan skipped Sonar.
    planned_sonar = [{"scanner": "sonar", "status": "scheduled"}]
    original_sonar = Case(
        When(run__profile__static_plan__contains=planned_sonar, then=Subquery(sonar)),
        output_field=CharField(),
    )
    return imports.annotate(sonar_state=original_sonar).annotate(
        progress=Case(
            When(run_id=None, then=F("status")),
            When(~Q(run__status__in=TERMINAL), then=F("run__status")),
            When(sonar_state__in=["queued", "running"], then=Value("running")),
            When(run__status__in=FAILURES, then=F("run__status")),
            When(run__status="partial", then=Value("partial")),
            When(
                run__profile__static_plan__contains=scheduled,
                sonar_state="submitted",
                then=Value("completed"),
            ),
            default=Value("partial"),
            output_field=CharField(),
        )
    )


def batch_counts(projects, imports):
    counts = projects.aggregate(
        projects=Count("id"),
        pending_projects=Count("id", filter=Q(status="pending")),
        skipped_projects=Count("id", filter=Q(status="skipped")),
        failed_projects=Count("id", filter=Q(status="failed")),
        limited_projects=Count("id", filter=Q(diagnostic_code="restricted_refs")),
    )
    states = dict(_progress(imports).values_list("progress").annotate(total=Count("pk")))
    branches = sum(states.values())
    finished = sum(n for status, n in states.items() if status in TERMINAL)
    failures = sum(n for status, n in states.items() if status in FAILURES)
    failed = counts["failed_projects"]
    if counts["pending_projects"] or finished < branches:
        status = "running"
    elif (failed or failures) and failures == branches:
        status = "failed"
    elif failed or counts["skipped_projects"] or failures or states.get("partial") or not branches:
        status = "partial"
    else:
        status = "completed"
    return {
        **counts,
        "branches": branches,
        "finished_branches": finished,
        "failed_branches": failures,
        "status": status,
    }


def _branch(row):
    code = row.diagnostic_code
    if row.progress == "partial" and row.run.status == "completed":
        code = (
            "sonar_submission_failed"
            if row.sonar_state and row.sonar_state != "submitted"
            else "incomplete_static_plan"
        )
    return {
        "project_id": row.project_id,
        "project_name": row.project.name,
        "ref": row.ref,
        "run_id": row.run_id,
        "status": row.progress,
        "diagnostic_code": code,
    }


def report(batch, user, page=1):
    if batch is None:
        return {"batch": None}
    projects, imports = _scope(batch, user)
    counts = batch_counts(projects, imports)
    # Put project-level issues first, including a failed later page of a partially read repo.
    offset = (page - 1) * PAGE_SIZE
    issues = counts["failed_projects"] + counts["skipped_projects"]
    results = []
    if offset < issues:
        problems = (
            projects.filter(status__in=["failed", "skipped"])
            .select_related("project")
            .order_by("project__name", "project_id")
        )
        results = [
            {
                "project_id": item.project_id,
                "project_name": item.project.name,
                "ref": None,
                "run_id": None,
                "status": item.status,
                "diagnostic_code": item.diagnostic_code,
            }
            for item in problems[offset : offset + PAGE_SIZE]
        ]
    start = max(offset - issues, 0)
    if len(results) < PAGE_SIZE and start < counts["branches"]:
        rows = (
            _progress(imports)
            .select_related("project", "run")
            .only("project__name", "ref", "run__status", "diagnostic_code")
            .order_by("project__name", "project_id", "ref")
        )
        results.extend(_branch(row) for row in rows[start : start + PAGE_SIZE - len(results)])
    return {
        "batch": {
            "id": batch.pk,
            "organization_id": batch.organization_id,
            "created_at": batch.created_at,
            **counts,
            "results": results,
            "next_page": page + 1 if offset + PAGE_SIZE < issues + counts["branches"] else None,
        }
    }


class ReportPage(StrictInput):
    page = serializers.IntegerField(min_value=1, max_value=2147483647, default=1)


class OrganizationStaticScans(APIView):
    def get(self, request, organization_id):
        if not owner_membership(request.user, organization_id).exists():
            raise PermissionDenied()
        query = ReportPage(data=request.query_params)
        query.is_valid(raise_exception=True)
        batch = batches(request.user, organization_id).first()
        return Response(
            report(batch, request.user, query.validated_data["page"]),
            headers={"Cache-Control": "private, no-store"},
        )

    def post(self, request, organization_id):
        StrictInput(data=request.data).is_valid(raise_exception=True)
        key = request.headers.get("Idempotency-Key", "").strip()
        if not key or len(key) > 128:
            raise serializers.ValidationError("Idempotency-Key required, maximum 128 characters")
        batch = start_batch(request.user, organization_id, key)
        return Response(report(batch, request.user), status=202)
