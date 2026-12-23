"""Use the same database predicates for SAST counters and paginated drill-downs."""

from django.db.models import Count, Exists, OuterRef, Q

from .models import CodeQLLocation, Occurrence
from .sast_policy import SCANNERS, limited_semgrep

FOCUS = ("priority", "medium_low", "review", "quality")


def groups(scanner, *, scoped=False):
    # The run view uses an observation's severity, the project view the finding's.
    priority = Q(severity__in=("critical", "high"))
    rated = Q(severity__in=("medium", "low"))
    if scanner == "semgrep":
        rule = "occurrence__finding__rule_id" if scoped else "rule_id"
        quality = rated & Q(**{rule + "__startswith": "appsec.logic."})
    else:
        quality = Q(severity="info")
    return {
        "priority": priority,
        "medium_low": rated & ~quality,
        "review": ~(priority | rated | quality),
        "quality": quality,
    }


def project_source(scanner):
    # A single card can recur in different runs and in personal CodeQL reports.
    criterion = Q(
        Exists(
            Occurrence.objects.filter(
                finding_id=OuterRef("pk"), observation__attempt__job__scanner=scanner
            )
        )
    )
    if scanner == "codeql":
        criterion |= Q(Exists(CodeQLLocation.objects.filter(finding_id=OuterRef("pk"))))
    return criterion


def focus_filter(focus, *, scanner=None, scoped=False):
    criterion = Q(pk__in=[])
    for name in SCANNERS:
        if scanner and scanner != name:
            continue
        source = Q(attempt__job__scanner=name) if scoped else project_source(name)
        criterion |= source & groups(name, scoped=scoped)[focus]
    return criterion


def latest_coverage(run, job):
    if not job:
        return "no_job"
    if job.status in {"blocked", "queued", "starting", "running", "collecting"}:
        return "pending"
    if job.coverage == "unsupported" or job.status == "unsupported":
        return "unsupported"
    if job.status != "succeeded":
        return "failed"
    if job.scanner == "semgrep" and (limited_semgrep(run.profile) or limited_semgrep(job.profile)):
        return "limited"
    if job.scanner == "codeql" and job.profile.get("uncovered_languages"):
        return "partial"
    return job.coverage if job.coverage in {"complete", "partial"} else "unknown"


def summary(active, latest):
    jobs = {job.scanner: job for job in latest.jobs.all()} if latest else {}
    return [
        {
            "scanner": scanner,
            "latest_coverage": latest_coverage(latest, jobs.get(scanner)),
            **active.filter(project_source(scanner)).aggregate(
                **{key: Count("pk", filter=criterion) for key, criterion in groups(scanner).items()}
            ),
        }
        for scanner in SCANNERS
    ]
