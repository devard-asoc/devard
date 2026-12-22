"""Filtered portfolio of accessible projects; no fabricated repository metadata."""

from django.db.models import (
    BigIntegerField,
    Case,
    CharField,
    Count,
    Exists,
    F,
    IntegerField,
    OuterRef,
    Q,
    Subquery,
    Value,
    When,
)
from django.db.models.functions import Cast, Coalesce
from django.utils import timezone
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import accessible_projects
from .dashboard import JOB_TERMINAL
from .models import Finding, GateEvaluation, Membership, Observation, ScanRun, SecurityHold
from .project_folders import in_folder, with_folder
from .project_languages import with_languages
from .views import project_metadata, run_metadata

TERMINAL = ["completed", "partial", "failed", "cancelled", "timed_out"]
GATES = {"pass", "fail", "pending", "error", "expired", "not_evaluated"}
PAGE_SIZE = 20


class Portfolio(APIView):
    def get(self, request):
        search = request.query_params.get("q", "").strip()
        gate = request.query_params.get("gate", "")
        try:
            page = int(request.query_params.get("page", "1"))
            if not 1 <= page <= 100000:
                raise ValueError()
        except ValueError:
            raise ValidationError("Invalid page") from None
        if len(search) > 200 or (gate and gate not in GATES):
            raise ValidationError("Invalid portfolio filter")
        runs = ScanRun.objects.filter(project_id=OuterRef("id")).order_by("-created_at", "-id")
        evaluations = GateEvaluation.objects.filter(run_id=OuterRef("latest_run_id")).order_by(
            "-evaluated_at", "-id"
        )
        holds = SecurityHold.objects.filter(
            project_id=OuterRef("id"), released_at__isnull=True, expires_at__gt=timezone.now()
        ).filter(Q(mr_iid__isnull=True) | Q(mr_iid=OuterRef("last_gate_mr_iid")))
        query = (
            accessible_projects(request.user)
            .select_related("organization", "group")
            .annotate(
                latest_run_id=Subquery(runs.values("id")[:1]),
                active_run_id=Subquery(runs.exclude(status__in=TERMINAL).values("id")[:1]),
            )
            .annotate(
                last_gate_status=Subquery(evaluations.values("status")[:1]),
                last_gate_expiry=Subquery(evaluations.values("expires_at")[:1]),
                last_gate_revision=Coalesce(
                    Cast(
                        Subquery(evaluations.values("inputs__security_revision")[:1]),
                        IntegerField(),
                    ),
                    Value(0),
                ),
                last_gate_mr_iid=Cast(
                    Subquery(evaluations.values("inputs__ci_context__mr_iid")[:1]),
                    BigIntegerField(),
                ),
                project_id_text=Cast("id", output_field=CharField()),
            )
            .annotate(active_hold=Exists(holds))
            .annotate(
                gate_status=Case(
                    When(last_gate_status="pass", active_hold=True, then=Value("fail")),
                    When(
                        Q(last_gate_status="pass") & ~Q(last_gate_revision=F("security_revision")),
                        then=Value("expired"),
                    ),
                    When(last_gate_status__isnull=True, then=Value("not_evaluated")),
                    When(last_gate_status="pending", then=Value("pending")),
                    When(last_gate_expiry__lte=timezone.now(), then=Value("expired")),
                    default=F("last_gate_status"),
                    output_field=CharField(),
                )
            )
        )
        query = in_folder(with_folder(query), request.query_params, recursive=bool(search or gate))
        query = with_languages(query)
        if search:
            query = query.filter(
                Q(name__icontains=search)
                | Q(project_id_text__icontains=search)
                | Q(technology_stack__icontains=search)
                | Q(provider_languages__icontains=search)
                | Q(snapshot_percentages__icontains='"' + search)
                | Q(team_name__icontains=search)
                | Q(group__name__icontains=search)
                | Q(folder_path__icontains=search)
                | Q(repository_name__icontains=search)
                | Q(organization__name__icontains=search)
            )
        if gate:
            query = query.filter(gate_status=gate)
        query = query.order_by("-created_at", "-id")
        total = query.count()
        projects = list(query[(page - 1) * PAGE_SIZE : page * PAGE_SIZE])
        ids = [p.id for p in projects]
        severity = {}
        for row in (
            Finding.objects.filter(project_id__in=ids)
            .exclude(Q(status="resolved") | Q(disposition="false_positive"))
            .values("project_id", "severity")
            .annotate(n=Count("id"))
        ):
            severity.setdefault(row["project_id"], {})[row["severity"]] = row["n"]
        owners = {}
        for m in (
            Membership.objects.filter(project_id__in=ids, role="owner", user__is_active=True)
            .select_related("user")
            .order_by("user__username")
        ):
            owners.setdefault(m.project_id, []).append(m.user.username)
        run_ids = [p.active_run_id or p.latest_run_id for p in projects]
        scan_runs = {
            r.id: r for r in ScanRun.objects.filter(id__in=run_ids).prefetch_related("jobs")
        }
        run_counts = {}
        for row in (
            Observation.objects.filter(attempt__job__run_id__in=run_ids)
            .values("attempt__job__run_id", "severity")
            .annotate(n=Count("occurrence__finding_id", distinct=True))
        ):
            run_counts.setdefault(row["attempt__job__run_id"], {})[row["severity"]] = row["n"]
        results = []
        for p in projects:
            run = scan_runs.get(p.active_run_id or p.latest_run_id)
            scan = None
            if run:
                jobs = list(run.jobs.all())
                scan = {
                    "run": run_metadata(run),
                    "jobs_total": len(jobs),
                    "jobs_finished": sum(j.status in JOB_TERMINAL for j in jobs),
                    "severity_counts": run_counts.get(run.id, {}),
                }
            results.append(
                {
                    "project": project_metadata(request.user, p),
                    "organization": p.organization.name,
                    "namespace": p.group.name if p.group else None,
                    "owners": owners.get(p.id, []),
                    "gate_status": p.gate_status,
                    "severity_counts": severity.get(p.id, {}),
                    "scan": scan,
                    "has_active_run": bool(p.active_run_id),
                }
            )
        return Response(
            {
                "results": results,
                "total": total,
                "next_page": page + 1 if page * PAGE_SIZE < total else None,
            }
        )
