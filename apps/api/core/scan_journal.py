"""Project-scoped, read-only timeline. Never return raw payloads or report contents."""

from collections import defaultdict
from datetime import timedelta

from django.db.models import Count, F, Max
from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.utils.crypto import salted_hmac
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import accessible_projects, authorize
from .dast_models import DastOccurrence
from .job_progress import validate_progress
from .models import Artifact, Observation, OutboxEvent, RegistryImport, ScanRun, SourceImport
from .scan_log_models import ScanLogEvent, safe_coverage, safe_diagnostic, safe_status

SCANNERS = frozenset(
    {
        "semgrep",
        "gitleaks",
        "syft",
        "grype",
        "osv",
        "trivy",
        "checkov",
        "codeql",
        "sbom-import",
        "zap",
        "nikto",
        "nuclei",
        "sonar",
    }
)
FINISHED = frozenset(
    {
        "completed",
        "succeeded",
        "failed",
        "partial",
        "skipped",
        "cancelled",
        "timed_out",
        "interrupted",
        "expired",
        "submitted",
        "rejected",
    }
)


def scanner_name(name):
    return name if name in SCANNERS else "unknown"


def runner_label(value):
    # Older runners have self-declared names. Keep them linkable without exposing text.
    return "#" + salted_hmac("scan-journal.runner", str(value), algorithm="sha256").hexdigest()[:12]


def elapsed(start, end):
    if start and end >= start:
        return (end - start) // timedelta(milliseconds=1)


def history(stream, stream_id):
    rows = ScanLogEvent.objects.filter(stream=stream, stream_id=stream_id).order_by("id")
    grouped = defaultdict(list)
    for row in rows:
        grouped[row.kind, row.subject_id].append(row)
    return grouped


def legacy_events(obj, kind, legacy, rows):
    """Use timestamps the old system actually stored. Do not backdate a current state."""
    initial = "leased" if kind == "attempt" and obj.fencing_token else "created"
    yield obj.created_at, 0, initial, None
    start = getattr(obj, "started_at", None)
    end = getattr(obj, "finished_at", None) or getattr(obj, "cancelled_at", None)
    final = safe_status(obj.status)
    recorded = {safe_status(r.status) for r in rows}
    for at, state in legacy:
        if rows and at >= rows[0].at:
            continue
        recorded.add(state)
        # Reuse the final state to add coverage to legacy run.state rows.
        yield at, 0, state, obj if end and not rows and state == final else None
    if start and "running" not in recorded:
        yield start, 0, "started", None
    if end and final not in recorded:
        yield end, 0, final, obj


class Journal:
    def __init__(self, stream_id):
        self.stream_id = stream_id
        self.partial = False
        self.events = []

    def add(self, at, kind, status, *, order=0, **fields):
        item = {key: value for key, value in fields.items() if value is not None and value != ""}
        item.update(at=at, kind=kind, status=status)
        self.events.append((at, order, item))

    def lifecycle(self, obj, kind, rows, *, legacy=(), **context):
        """Replay each entity independently so parallel jobs never share clocks."""
        events = [(r.at, r.id, safe_status(r.status), r) for r in rows]
        if not rows or not rows[0].initial:
            self.partial = True
            events.extend(legacy_events(obj, kind, legacy, rows))

        queued = started = None
        events.sort(key=lambda event: event[:2])
        for index, (at, order, state, row) in enumerate(events):
            info = dict(context)
            if row:
                info.update(
                    coverage=safe_coverage(getattr(row, "coverage", "")),
                    diagnostic_code=safe_diagnostic(getattr(row, "diagnostic_code", "")),
                    exit_code=getattr(row, "exit_code", None),
                )
            if state == "blocked":
                until = events[index + 1][0] if index + 1 < len(events) else timezone.now()
                info["wait_ms"] = elapsed(at, until)
            elif state == "queued":
                queued, started = at, None
                if index == len(events) - 1 and obj.status == "queued":
                    info["wait_ms"] = elapsed(at, timezone.now())
            elif state in {"running", "started", "leased", "resolving", "fetching"}:
                if queued:
                    info["wait_ms"] = elapsed(queued, at)
                    queued = None
                started = started or at
            elif state in FINISHED:
                info["wait_ms"] = elapsed(queued, at)
                info["duration_ms"] = elapsed(started, at)
                if kind == "personal" and state == "completed":
                    info["count"] = obj.findings
                elif kind == "dast" and state in {"completed", "partial"}:
                    count = DastOccurrence.objects.filter(run=obj).count()
                    if count or (row and row.coverage == "complete"):
                        info["count"] = count
            if state not in {"created", "queued", "blocked"} and getattr(obj, "runner_id", None):
                info["runner"] = runner_label(obj.runner_id)
            self.add(at, kind, state, order=order, **info)

    def data(self):
        ordered = sorted(self.events, key=lambda event: event[:2])
        return {
            "stream_id": str(self.stream_id),
            "partial_history": self.partial,
            "entries": [dict(entry, seq=i) for i, (_, _, entry) in enumerate(ordered, start=1)],
        }


def add_secondary(journal, obj, stream, scanner=None):
    rows = history(stream, obj.id)[stream, obj.id]
    journal.lifecycle(obj, stream, rows, scanner=scanner_name(scanner) if scanner else None)


def secondary_journal(obj, stream, *, scanner=None):
    journal = Journal(obj.id)
    add_secondary(journal, obj, stream, scanner)
    return journal.data()


def outbox_events(journal, run, attempts):
    legacy = defaultdict(list)
    rows = (
        OutboxEvent.objects.filter(
            run=run,
            kind__in=["run.created", "run.state", "job.retry", "job.expired", "job.progress"],
        )
        .order_by("created_at", "id")
        .values_list("created_at", "kind", "payload")
    )
    for at, kind, payload in rows:
        if not isinstance(payload, dict):
            continue
        if kind in {"run.created", "run.state"}:
            legacy[str(run.id)].append((at, safe_status(payload.get("status"))))
        elif kind in {"job.retry", "job.expired"} and isinstance(payload.get("job_id"), str):
            legacy[payload["job_id"]].append((at, safe_status(payload.get("status"))))
        elif kind == "job.progress" and isinstance(payload.get("attempt_id"), str):
            context = attempts.get(payload["attempt_id"])
            if not context:
                continue
            data = {k: v for k, v in payload.items() if k != "attempt_id"}
            if not data:
                continue
            try:
                validate_progress(data, context["scanner"])
            except ValidationError:
                continue
            journal.add(at, "progress", data["stage"], language=data.get("language"), **context)
    return legacy


def add_reports(journal, run, attempts, completed):
    reports = Artifact.objects.filter(attempt__job__run=run).order_by("created_at", "id")
    received = set()
    for at, attempt_id, size in reports.values_list("created_at", "attempt_id", "size"):
        if context := attempts.get(str(attempt_id)):
            received.add(str(attempt_id))
            journal.add(at, "artifact", "received", size_bytes=size, **context)
    if not received:
        return
    counts = (
        Observation.objects.filter(
            attempt__job__run=run, occurrence__finding__project_id=run.project_id
        )
        .values("attempt_id")
        .annotate(
            total=Count("occurrence__finding_id", distinct=True), at=Max("occurrence__created_at")
        )
        .order_by("attempt_id")
    )
    for row in counts:
        if context := attempts.get(str(row["attempt_id"])):
            received.discard(str(row["attempt_id"]))
            journal.add(row["at"], "findings", "recorded", count=row["total"], **context)
    # A missing or incomplete result must never be presented as zero findings.
    for attempt_id in sorted(received & completed.keys()):
        journal.add(completed[attempt_id], "findings", "recorded", count=0, **attempts[attempt_id])


def run_journal(run, *, not_applicable=None):
    journal = Journal(run.id)
    for model, stream in ((SourceImport, "import"), (RegistryImport, "registry")):
        for source in model.objects.filter(run=run, project_id=run.project_id).order_by("id"):
            add_secondary(journal, source, stream)
    if run.snapshot.project_id == run.project_id:
        journal.add(run.snapshot.created_at, "snapshot", "created")

    rows = history("run", run.id)
    jobs = {
        job.id: job
        for job in run.jobs.defer("profile")
        .prefetch_related("attempts")
        .order_by("created_at", "id")
    }
    contexts, attempts, completed = {}, {}, {}
    for job in jobs.values():
        context = {"job_id": str(job.id), "scanner": scanner_name(job.scanner)}
        if dependency := jobs.get(job.depends_on_id):
            context["depends_on"] = scanner_name(dependency.scanner)
        contexts[job.id] = context
        for attempt in job.attempts.all():
            info = dict(context, attempt=attempt.attempt_number, attempt_id=str(attempt.id))
            attempts[str(attempt.id)] = info
            if (
                attempt.status == "succeeded"
                and attempt.finished_at
                and job.coverage == "complete"
                and context["scanner"] not in {"unknown", "syft", "sbom-import"}
            ):
                completed[str(attempt.id)] = attempt.finished_at
            journal.lifecycle(attempt, "attempt", rows["attempt", attempt.id], **info)

    legacy = outbox_events(journal, run, attempts)
    journal.lifecycle(run, "run", rows["run", run.id], legacy=legacy[str(run.id)])
    if isinstance(not_applicable, list):
        scheduled = {job.scanner for job in jobs.values()}
        for scanner in ("codeql", "osv", "checkov"):
            if scanner in not_applicable and scanner not in scheduled:
                admission = rows["run", run.id]
                at = admission[0].at if admission and admission[0].initial else run.created_at
                journal.add(
                    at,
                    "job",
                    "skipped",
                    order=admission[0].id if admission else 0,
                    scanner=scanner,
                    diagnostic_code="not_applicable",
                )
    for job in jobs.values():
        journal.lifecycle(
            job, "job", rows["job", job.id], legacy=legacy[str(job.id)], **contexts[job.id]
        )
    add_reports(journal, run, attempts, completed)
    for at, status in run.gate_evaluations.order_by("evaluated_at", "id").values_list(
        "evaluated_at", "status"
    ):
        if status in {"pending", "pass", "fail", "expired", "error"}:
            journal.add(at, "gate", status)
    return journal.data()


class RunJournal(APIView):
    def get(self, request, id):
        run = get_object_or_404(
            ScanRun.objects.select_related("snapshot")
            .annotate(not_applicable=F("profile__ci_not_applicable"))
            .only(
                "project_id",
                "created_at",
                "started_at",
                "finished_at",
                "status",
                "coverage",
                "snapshot__project_id",
                "snapshot__created_at",
            ),
            id=id,
            project__in=accessible_projects(request.user),
        )
        authorize(request.user, run.project_id, "logs:read")
        return Response(
            run_journal(run, not_applicable=run.not_applicable),
            headers={"Cache-Control": "private, no-store"},
        )
