"""Bounded progress metadata for run viewers. Never accept scanner log text."""

from collections import defaultdict
from datetime import timedelta

from django.db.models import Count
from rest_framework.exceptions import ValidationError

from .models import Observation, OutboxEvent

LEASE_DURATION = timedelta(seconds=60)
STAGES = {"inputs_ready", "database_ready", "analyzing"}
CODEQL_STAGES = {"codeql_setup", "codeql_database", "codeql_queries", "codeql_merge"}
LANGUAGE_STAGES = {"codeql_database", "codeql_queries"}
LANGUAGES = {"actions", "cpp", "csharp", "go", "java", "javascript", "python", "ruby", "rust"}


def validate_progress(data, scanner):
    # Existing executors send an empty object. The runner cannot report completion.
    if not isinstance(data, dict) or set(data) - {"stage", "language"}:
        raise ValidationError("Invalid progress fields")
    if not data:
        return
    stage = data.get("stage")
    if not isinstance(stage, str) or stage not in STAGES | CODEQL_STAGES:
        raise ValidationError("Invalid progress stage")
    if stage in CODEQL_STAGES and scanner != "codeql":
        raise ValidationError("Unexpected CodeQL stage")
    if stage == "database_ready" and scanner not in {"grype", "trivy"}:
        raise ValidationError("Unexpected database stage")
    if stage in LANGUAGE_STAGES:
        language = data.get("language")
        if not isinstance(language, str) or language not in LANGUAGES:
            raise ValidationError("Invalid progress language")
    elif "language" in data:
        raise ValidationError("Unexpected progress language")


def record_progress(attempt, run, data):
    """Caller holds the run and attempt locks. Store each milestone at most once."""
    validate_progress(data, attempt.job.scanner)
    if not data or attempt.status == "collecting":
        return
    payload = {"attempt_id": str(attempt.id), "stage": data["stage"]}
    if "language" in data:
        payload["language"] = data["language"]
    OutboxEvent.objects.get_or_create(run=run, kind="job.progress", payload=payload)


def run_progress(run):
    result = defaultdict(list)
    events = OutboxEvent.objects.filter(run=run, kind="job.progress").order_by("created_at", "id")
    for event in events:
        stage = event.payload.get("stage")
        if stage not in STAGES | CODEQL_STAGES:
            continue
        item = {"stage": stage, "timestamp": event.created_at}
        if stage in LANGUAGE_STAGES and event.payload.get("language") in LANGUAGES:
            item["language"] = event.payload["language"]
        result[event.payload["attempt_id"]].append(item)
    return result


def job_finding_counts(run):
    """Use the severity recorded in this run, independent of later project triage."""
    grouped = (
        Observation.objects.filter(
            attempt__job__run=run, occurrence__finding__project_id=run.project_id
        )
        .values("attempt__job_id", "severity")
        .annotate(count=Count("occurrence__finding_id", distinct=True))
    )
    counts = defaultdict(dict)
    for item in grouped:
        counts[item["attempt__job_id"]][item["severity"]] = item["count"]
    return counts


def semgrep_coverage(run):
    """Expose counts only. Private reports and parser messages stay in storage."""
    fields = ("expected_files", "scanned_files", "error_count", "parse_error_count")
    rows = OutboxEvent.objects.filter(run=run, kind="job.semgrep_coverage")
    result = {}
    for row in rows.values_list("payload", flat=True):
        if not isinstance(row, dict) or not isinstance(row.get("attempt_id"), str):
            continue
        if not all(type(row.get(key)) is int and row[key] >= 0 for key in fields):
            continue
        if row["scanned_files"] > row["expected_files"] or row["parse_error_count"] > row["error_count"]:
            continue
        result[row["attempt_id"]] = {key: row[key] for key in fields}
    return result


def last_heartbeat(attempt):
    # A capped lease no longer uniquely identifies a heartbeat time.
    if attempt.status == "running" and attempt.lease_expires_at < attempt.hard_deadline:
        return attempt.lease_expires_at - LEASE_DURATION
    return None
