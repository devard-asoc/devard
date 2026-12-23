"""Project pulse from persisted findings, manual decisions and scanner jobs."""

from datetime import timedelta

from django.conf import settings
from django.db.models import Count, Q
from django.db.models.functions import TruncDate
from django.utils import timezone
from rest_framework.response import Response
from rest_framework.views import APIView

from . import sast_focus
from .authorization import accessible_projects, authorize, can_run_all_static
from .gates import metadata as gate_metadata
from .models import Finding, GateEvaluation, Observation, ScannerJob, ScanRun, TriageDecision
from .profile import (
    DatabaseExpired,
    ProfileUnavailable,
    active_profile,
    database_expiry,
    gitleaks_profile,
    inventory_profile,
)
from .views import run_metadata, scanner_profile_metadata

JOB_TERMINAL = {"succeeded", "failed", "cancelled", "timed_out", "skipped", "unsupported"}


def counts(query, field="severity"):
    return {
        row[field]: row["n"] for row in query.values(field).annotate(n=Count("id", distinct=True))
    }


def finding_metadata(rows, *, observations=None):
    """Bounded page enrichment without snippets or raw reports."""
    ids = [f.id for f in rows]
    scoped = observations is not None
    if not scoped:
        observations = Observation.objects.all()
    observations = (
        observations.filter(occurrence__finding_id__in=ids)
        .values(
            "occurrence__finding_id",
            "attempt__job__scanner" if scoped else "provenance",
            "location",
            "severity",
        )
        .order_by("-created_at", "-id")
    )
    details = {}
    for o in observations:
        meta = details.setdefault(
            o["occurrence__finding_id"],
            {
                "scanners": set(),
                "cwes": set(),
                "start_line": o["location"].get("start_line"),
                "severity": o["severity"],
            },
        )
        scanner = (
            o["attempt__job__scanner"] if scoped else o["provenance"].get("scanner", "unknown")
        )
        meta["scanners"].add(scanner)
        meta["cwes"].update(o["location"].get("cwes", []))
    if not scoped:
        from .dast_models import DastOccurrence
        from .models import CodeQLLocation

        for o in CodeQLLocation.objects.filter(finding_id__in=ids):
            meta = details.setdefault(
                o.finding_id, {"scanners": set(), "cwes": set(), "start_line": o.start_line}
            )
            meta["scanners"].add("codeql")
            meta["cwes"].update(o.cwes)
        for o in DastOccurrence.objects.filter(finding_id__in=ids).select_related("run"):
            meta = details.setdefault(
                o.finding_id, {"scanners": set(), "cwes": set(), "start_line": None}
            )
            meta["scanners"].add(o.run.scanner)
            if o.cwe:
                meta["cwes"].add(o.cwe)
    return [
        dict(
            id=f.id,
            project_id=f.project_id,
            title=f.title,
            severity=details[f.id]["severity"] if scoped else f.severity,
            rule_id=f.rule_id,
            path=f.path,
            status=f.status,
            disposition=f.disposition,
            triage_revision=f.triage_revision,
            created_at=f.created_at,
            scanners=sorted(details.get(f.id, {}).get("scanners", [])),
            cwes=sorted(details.get(f.id, {}).get("cwes", [])),
            start_line=details.get(f.id, {}).get("start_line"),
        )
        for f in rows
    ]


class Activity(APIView):
    def get(self, request):
        jobs = ScannerJob.objects.filter(
            run__project__in=accessible_projects(request.user)
        ).exclude(run__status__in=["completed", "partial", "failed", "cancelled", "timed_out"])
        from .dast_models import DastRun
        from .models import PersonalCodeQLJob
        from .tracker_models import SonarSubmission

        sonar = SonarSubmission.objects.filter(run__project__in=accessible_projects(request.user))

        personal = PersonalCodeQLJob.objects.filter(owner=request.user, snapshot__project__in=accessible_projects(request.user))
        dynamic = DastRun.objects.filter(target__project__in=accessible_projects(request.user))
        return Response(
            {
                "running_jobs": jobs.filter(
                    status__in=["starting", "running", "collecting"]
                ).count()
                + dynamic.filter(status="running").count()
                + personal.filter(status="running").count()
                + sonar.filter(status="running",deadline__gt=timezone.now()).count(),
                "queued_jobs": jobs.filter(status__in=["queued", "blocked"]).count()
                + dynamic.filter(status="queued").count()
                + personal.filter(status="queued").count()
                + sonar.filter(status="queued",created_at__gt=timezone.now()-timedelta(hours=1)).count(),
                "observed_at": timezone.now(),
            }
        )


class Overview(APIView):
    def get(self, request, id):
        authorize(request.user, id)
        now = timezone.now()
        today = now.date()
        first = today - timedelta(days=29)
        query = Finding.objects.filter(project_id=id)
        active = query.exclude(Q(status="resolved") | Q(disposition="false_positive"))
        new = {
            str(r["day"]): r["n"]
            for r in query.filter(created_at__date__gte=first)
            .annotate(day=TruncDate("created_at"))
            .values("day")
            .annotate(n=Count("id"))
        }
        resolved = {
            str(r["day"]): r["n"]
            for r in TriageDecision.objects.filter(
                finding__project_id=id, status="resolved", created_at__date__gte=first
            )
            .exclude(previous_status="resolved")
            .annotate(day=TruncDate("created_at"))
            .values("day")
            .annotate(n=Count("finding_id", distinct=True))
        }
        trend = [
            {
                "date": first + timedelta(days=i),
                "new": new.get(str(first + timedelta(days=i)), 0),
                "resolved": resolved.get(str(first + timedelta(days=i)), 0),
            }
            for i in range(30)
        ]
        categories = []
        for name, scanners in [
            ("SAST", ["semgrep", "codeql"]),
            ("Secrets", ["gitleaks"]),
            ("Vulnerable dependencies", ["grype", "trivy", "osv"]),
            ("IaC", ["checkov"]),
        ]:
            criterion = Q(occurrence__observation__attempt__job__scanner__in=scanners)
            if name == "SAST":
                criterion |= Q(codeql_locations__isnull=False)
            categories.append(
                {
                    "name": name,
                    "count": active.filter(criterion)
                    .distinct()
                    .count(),
                }
            )
        runs = []
        recent = list(
            ScanRun.objects.filter(project_id=id)
            .prefetch_related("jobs")
            .order_by("-created_at")[:10]
        )
        for run in recent:
            jobs = list(run.jobs.all())
            # Counts are per run, not "new findings" relative to an inferred ZIP baseline.
            severity_counts = {
                r["severity"]: r["n"]
                for r in Observation.objects.filter(attempt__job__run=run)
                .values("severity")
                .annotate(n=Count("occurrence__finding_id", distinct=True))
            }
            runs.append(
                {
                    "run": run_metadata(run),
                    "jobs_total": len(jobs),
                    "jobs_finished": sum(j.status in JOB_TERMINAL for j in jobs),
                    "severity_counts": severity_counts,
                }
            )
        latest_gate = None
        if recent:
            evaluation = (
                GateEvaluation.objects.filter(run=recent[0])
                .select_related("policy")
                .order_by("-evaluated_at", "-id")
                .first()
            )
            if evaluation:
                g = gate_metadata(evaluation)
                latest_gate = {
                    "run_id": str(recent[0].id),
                    "status": g["status"],
                    "policy_version": g["policy"]["version"],
                    "evaluated_at": g["evaluated_at"],
                }
        return Response(
            {
                "project_id": id,
                "total_findings": query.count(),
                "active_findings": active.count(),
                "severity_counts": counts(active),
                "sast_summary": sast_focus.summary(active, recent[0] if recent else None),
                "weekly": {
                    "new": sum(r["new"] for r in trend[-7:]),
                    "resolved": sum(r["resolved"] for r in trend[-7:]),
                },
                "trend": trend,
                "categories": categories,
                "runs": runs,
                "latest_gate": latest_gate,
                "observed_at": now,
            }
        )


class Capabilities(APIView):
    def get(self, request, id):
        project = authorize(request.user, id)
        items = []
        ready = {}
        trivy_enabled = "*" in settings.TRIVY_PROJECT_IDS or str(id) in settings.TRIVY_PROJECT_IDS
        source_checks = (
            "*" in settings.SOURCE_CHECK_PROJECT_IDS or str(id) in settings.SOURCE_CHECK_PROJECT_IDS
        )
        conditional = {"osv", "checkov"}
        for scanner, load in [
            ("semgrep", active_profile),
            ("gitleaks", gitleaks_profile),
            ("syft", lambda: inventory_profile("syft")),
            ("osv", lambda: inventory_profile("osv") if source_checks else None),
            ("checkov", lambda: inventory_profile("checkov") if source_checks else None),
            ("grype", lambda: inventory_profile("grype")),
            ("trivy", lambda: inventory_profile("trivy") if trivy_enabled else None),
        ]:
            unavailable_reason = None
            expires_at = None
            code = None
            if scanner in conditional and not source_checks:
                unavailable_reason = "Сканер не включён для этого проекта. Администратор должен подключить его и исполнителя."
            elif scanner == "trivy" and not trivy_enabled:
                unavailable_reason = "Trivy не включён для этого проекта. Администратор должен подключить его и исполнителя."
            try:
                dependency = "syft" if scanner in {"grype", "trivy"} else "semgrep"
                profile = (
                    load()
                    if scanner in {"semgrep", "osv", "checkov"} or ready.get(dependency)
                    else None
                )
                if profile:
                    expires_at = database_expiry(profile)
            except ProfileUnavailable as error:
                profile = None
                unavailable_reason = str(error.detail)
                code = error.diagnostic_code
                if isinstance(error, DatabaseExpired):
                    expires_at = error.expires_at
            if scanner == "semgrep" and profile:
                from scanners.adapters.semgrep.parser import RULES

                profile = {**profile, "semgrep_rules": sorted(RULES)}
            ready[scanner] = bool(profile)
            items.append(
                {
                    "scanner": scanner,
                    "ready": bool(profile),
                    "database_expires_at": expires_at,
                    "unavailable_code": code,
                    # Conditional source checks cannot be required until the manifest exists.
                    "blocks_standard_run": not profile
                    and scanner not in conditional
                    and (
                        code is not None
                        or scanner == "semgrep"
                        or (trivy_enabled and scanner in {"syft", "trivy"})
                    ),
                    "unavailable_reason": None
                    if profile
                    else (
                        unavailable_reason
                        or "Не настроен проверенный профиль сканера или его зависимость."
                    ),
                    "profile": scanner_profile_metadata(profile) if profile else None,
                }
            )
        from .gitlab import FetchError
        from .models import RepositoryConnection
        from .repositories import verified_binding

        connection = RepositoryConnection.objects.filter(project_id=id).first()
        try:
            git_ready = bool(connection and verified_binding(connection))
        except FetchError:
            git_ready = False
        scope = settings.CODEQL_CI_PROJECTS
        codeql_scope = "disabled"
        if scope == {"*"}:
            codeql_scope = "automatic"
        elif scope == {"all-private"}:
            codeql_scope = "private_ci"
        elif "*" in scope or str(id) in scope:
            codeql_scope = "ci"
        return Response(
            {
                "can_run_all_static": can_run_all_static(request.user, project),
                "static_scanners": items,
                "codeql_scope": codeql_scope,
                "git_available": git_ready,
                "dast_available": any(
                    str(b.get("project_id")) == str(id)
                    for b in __import__("core.dast", fromlist=["config"])
                    .config()["networks"]
                    .values()
                ),
            }
        )
