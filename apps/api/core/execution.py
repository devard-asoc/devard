"""Stage-0 queue, lease fencing and transactional ingestion."""

import hashlib
import json
import uuid
import zipfile
from collections import Counter
from datetime import timedelta
from pathlib import Path

from django.conf import settings
from django.core import signing
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from rest_framework.exceptions import ValidationError

from scanners.adapters.semgrep.languages import supported
from scanners.adapters.semgrep.parser import (
    PARSER_VERSION,
    POLICY_SHA256,
    ParseError,
    parse_with_coverage,
)

from .job_progress import LEASE_DURATION, record_progress
from .models import (
    Artifact,
    AuditEvent,
    Evidence,
    Finding,
    JobAttempt,
    Observation,
    Occurrence,
    OutboxEvent,
    Project,
    ScannerJob,
    ScanRun,
)
from .profile import database_expiry
from .sast_policy import SCANNERS as SAST_SCANNERS
from .sast_policy import card_severity, semgrep_rating
from .scan_log_codes_v3 import RUNNER_REPORT_DETAILS
from .services import Conflict, authorize
from .storage import MAX_REPORT, MAX_SOURCE, read_bytes, seekable, store

ACTIVE_ATTEMPTS = {"leased", "running", "collecting"}
TERMINAL = {"completed", "partial", "failed", "cancelled", "timed_out"}
REPORT_ISSUES = RUNNER_REPORT_DETAILS | frozenset({
    "report_invalid_json", "report_preparation_failed", "report_upload_failed", "report_rejected",
})


def database_issue(job, at):
    """Check the immutable job profile. Never substitute a newer DB after admission."""
    if job.scanner not in {"grype", "trivy", "osv"}:
        return ""
    try:
        expires = database_expiry(job.profile)
        if expires is None:
            # Legacy, database-free fixtures do not claim database provenance.
            return "database_timestamp_invalid" if job.profile.get("database_sha256") else ""
        return "database_expired" if at > expires else ""
    except (ValueError, TypeError, AttributeError, OverflowError):
        return "database_timestamp_invalid"


def runner_failure(scanner, exit_code):
    if scanner == "codeql":
        return {
            32: "codeql_no_extracted_code",
            33: "codeql_query_timeout",
            99: "codeql_out_of_memory",
        }.get(exit_code, "runner_error")
    return "runner_error"


def event(run, status, coverage=None):
    run.status = status
    if coverage:
        run.coverage = coverage
    if status == "running" and run.started_at is None:
        run.started_at = timezone.now()
    if status in TERMINAL:
        run.finished_at = timezone.now()
    run.save(update_fields=["status", "coverage", "started_at", "finished_at"])
    OutboxEvent.objects.create(run=run, kind="run.state", payload={"status": status})


def lease(
    runner_id,
    scanners=("semgrep",),
    *,
    project_id=None,
    exclude_project_ids=(),
    runner_identity=None,
    run_scope=None,
):
    reap_expired(project_id=project_id, run_scope=run_scope)
    with transaction.atomic():
        candidates = ScanRun.objects.filter(**(run_scope or {}))
        if project_id is not None:
            candidates = candidates.filter(project_id=project_id)
        if exclude_project_ids:
            candidates = candidates.exclude(project_id__in=exclude_project_ids)
        run = (
            candidates.select_for_update(skip_locked=True, of=("self",))
            .filter(
                status__in=["queued", "running", "processing"],
                jobs__status="queued",
                jobs__scanner__in=scanners,
            )
            .order_by("created_at")
            .first()
        )
        if run is None:
            return None
        job = (
            ScannerJob.objects.select_for_update()
            .filter(run=run, scanner__in=scanners, status="queued")
            .order_by("created_at", "id")
            .first()
        )
        if job is None or job.attempts.count() >= job.max_attempts:
            return None
        now = timezone.now()
        if issue := database_issue(job, now):
            job.status, job.coverage, job.diagnostic_code = "failed", "error", issue
            job.save(update_fields=["status", "coverage", "diagnostic_code"])
            aggregate_run(run)
            from .finding_lifecycle import reconcile_run

            reconcile_run(run)
            return None
        job.fencing_token += 1
        job.status = "running"
        job.save()
        attempt = JobAttempt.objects.create(
            job=job,
            attempt_number=job.attempts.count() + 1,
            runner_id=runner_id,
            fencing_token=job.fencing_token,
            lease_expires_at=now + LEASE_DURATION,
            hard_deadline=now + timedelta(seconds=900 if job.scanner == "codeql" else 300),
        )
        claims = {"attempt": str(attempt.id), "runner": runner_id, "fence": attempt.fencing_token}
        if runner_identity is not None:
            from .runner_models import RunnerAttemptBinding

            RunnerAttemptBinding.objects.create(
                attempt=attempt,
                runner=runner_identity,
                credential_revision=runner_identity.revision,
            )
            claims.update(
                runner_identity=str(runner_identity.id), runner_revision=runner_identity.revision
            )
        event(run, "running")
        token = signing.dumps(
            claims,
            salt="runner-job",
        )
        return {
            "attempt_id": str(attempt.id),
            "job_id": str(job.id),
            "run_id": str(run.id),
            "fencing_token": attempt.fencing_token,
            "capability": token,
            "hard_deadline": attempt.hard_deadline.isoformat(),
            "archive_sha256": run.snapshot.archive_sha256,
            "profile": job.profile,
            "scanner": job.scanner,
            "attempt_number": attempt.attempt_number,
            "report_diagnostics": True,
            "report_diagnostics_v2": True,
            "input_kind": "sbom" if job.input_artifact_id else "zip",
            "input_sha256": job.input_artifact.sha256
            if job.input_artifact_id
            else run.snapshot.archive_sha256,
        }


def locked_attempt(attempt_id):
    # All mutations lock run before attempt to serialize finalize/cancel/reaper.
    attempt = JobAttempt.objects.select_related("job__run__snapshot").get(id=attempt_id)
    run = ScanRun.objects.select_for_update().get(id=attempt.job.run_id)
    attempt = JobAttempt.objects.select_for_update().select_related("job").get(id=attempt_id)
    return attempt, run


def check_live(attempt, run):
    now = timezone.now()
    if (
        run.status in TERMINAL
        or attempt.status not in ACTIVE_ATTEMPTS
        or attempt.job.status != "running"
        or attempt.lease_expires_at <= now
        or attempt.hard_deadline <= now
        or attempt.fencing_token != attempt.job.fencing_token
    ):
        raise Conflict("Attempt is expired or revoked")


def heartbeat(attempt_id, progress=None):
    with transaction.atomic():
        attempt, run = locked_attempt(attempt_id)
        check_live(attempt, run)
        if progress is not None:
            record_progress(attempt, run, progress)
        if attempt.status == "leased":
            attempt.status = "running"
        attempt.lease_expires_at = min(
            timezone.now() + LEASE_DURATION, attempt.hard_deadline
        )
        attempt.save(update_fields=["lease_expires_at", "status"])
        return {"status": run.status}


def sources_for(snapshot, include=supported):
    result = {}
    with (
        seekable(snapshot.object_key, MAX_SOURCE) as source_archive,
        zipfile.ZipFile(source_archive) as archive,
    ):
        import unicodedata

        names = {unicodedata.normalize("NFC", item.filename): item for item in archive.infolist()}
        for item in snapshot.manifest:
            if include(item["path"]):
                content = archive.read(names[item["path"]])
                if hashlib.sha256(content).hexdigest() != item["sha256"]:
                    raise ParseError("snapshot_hash")
                result[item["path"]] = content
    return result


def source_check_report(job, snapshot, report):
    from scanners.adapters.source_checks import parse_report

    from .source_scope import source_paths

    paths = set(source_paths(job.scanner, snapshot, expanded=job.profile.get("id", "").endswith("-v2")))
    sources = sources_for(snapshot, paths.__contains__)
    return parse_report(report, job.scanner, sources, job.profile)


def store_report(attempt_id, content):
    from scanners.adapters.semgrep.parser import MAX_REPORT

    if len(content) > MAX_REPORT:
        raise ValidationError("Report too large")
    with transaction.atomic():
        attempt, run = locked_attempt(attempt_id)
        check_live(attempt, run)
        if attempt.job.scanner == "gitleaks":
            from scanners.adapters.gitleaks.parser import parse as parse_secrets

            from .secret_keys import project_key

            try:
                parse_secrets(
                    content,
                    run.snapshot.manifest,
                    attempt.job.profile["scanner_version"],
                    project_key(run.project_id)["key_id"],
                )
            except ValueError:
                raise ValidationError("Expected a valid redacted Gitleaks report") from None
        if attempt.job.scanner in {"osv", "checkov"}:
            try:
                source_check_report(attempt.job, run.snapshot, content)
            except ValueError:
                raise ValidationError("Expected a bounded scanner report for this snapshot") from None
        attempt.status = "collecting"
        attempt.save(update_fields=["status"])
        digest = hashlib.sha256(content).hexdigest()
        prior = Artifact.objects.filter(attempt=attempt).first()
        if prior:
            if prior.sha256 != digest:
                raise Conflict("A different report is already uploaded")
            return prior
        key = f"reports/{uuid.uuid4().hex}.json"
        import tempfile

        temporary_root = Path(settings.ARTIFACT_ROOT) / "quarantine"
        temporary_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        with tempfile.NamedTemporaryFile(dir=temporary_root) as temporary:
            temporary.write(content)
            temporary.flush()
            stored = False
            try:
                store().put_file(key, Path(temporary.name))
                stored = True
                return Artifact.objects.create(
                    attempt=attempt, object_key=key, sha256=digest, size=len(content)
                )
            except BaseException:
                if stored:
                    store().delete(key)
                raise


def finalize(attempt_id, payload):
    if (
        not isinstance(payload, dict)
        or set(payload) - {"report_issue"} != {"exit_code", "outcome"}
        or type(payload["exit_code"])
        not in (
            int,
            type(None),
        )
    ):
        raise ValidationError("Expected exit_code and outcome")
    if payload["outcome"] not in ("completed", "failed", "timed_out"):
        raise ValidationError("Invalid outcome")
    if "report_issue" in payload and (
        payload["outcome"] != "failed"
        or not isinstance(payload["report_issue"], str)
        or payload["report_issue"] not in REPORT_ISSUES
    ):
        raise ValidationError("Invalid report issue")
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    with transaction.atomic():
        attempt, run = locked_attempt(attempt_id)
        if attempt.finalize_sha256:
            if attempt.finalize_sha256 != digest:
                raise Conflict("Conflicting finalize")
            return {"status": run.status, "run_id": str(run.id)}
        check_live(attempt, run)
        artifact = Artifact.objects.filter(attempt=attempt).first()
        outcome = payload["outcome"]
        parsed, coverage = [], "error"
        diagnostic = payload.get("report_issue", "")
        if outcome == "completed":
            event(run, "processing")
            # Only checks here can identify a specific failure. Parser and storage
            # exception messages may contain private data or resemble these codes.
            failure_code = "report_validation_failed"
            try:
                valid_exit_codes = {
                    "gitleaks": (0, 10),
                    "syft": (0,),
                    "codeql": (0,),
                    "grype": (0,),
                    "trivy": (0,),
                    "osv": (0, 1, 128),
                }.get(attempt.job.scanner, (0, 1))
                if not artifact:
                    failure_code = "report_missing"
                    raise ParseError("execution_error")
                if payload["exit_code"] not in valid_exit_codes:
                    failure_code = "report_exit_unexpected"
                    raise ParseError("execution_error")
                try:
                    report = read_bytes(artifact.object_key, MAX_REPORT)
                except (OSError, ValueError):
                    failure_code = "report_read_failed"
                    raise
                if hashlib.sha256(report).hexdigest() != artifact.sha256:
                    failure_code = "report_hash_mismatch"
                    raise ParseError("report_hash")
                if attempt.job.scanner == "semgrep":
                    if attempt.job.profile.get("rules_sha256") != POLICY_SHA256:
                        raise ParseError("ruleset_mismatch")
                    parsed, coverage, counters = parse_with_coverage(
                        report, sources_for(run.snapshot), attempt.job.profile["scanner_version"]
                    )
                    enabled_rules = attempt.job.profile.get("semgrep_rules")
                    if enabled_rules and any(row["rule_id"] not in enabled_rules for row in parsed):
                        raise ParseError("unselected_rule")
                    for row in parsed:
                        row["metadata"] = {
                            "sast": semgrep_rating(
                                row["rule_id"],
                                row["original_severity"],
                                attempt.job.profile["rules_sha256"],
                            )
                        }
                    OutboxEvent.objects.create(
                        run=run,
                        kind="job.semgrep_coverage",
                        payload={"attempt_id": str(attempt.id), **counters},
                    )
                elif attempt.job.scanner == "gitleaks":
                    from scanners.adapters.gitleaks.parser import parse as parse_secrets

                    from .secret_keys import project_key

                    parsed, coverage = parse_secrets(
                        report,
                        run.snapshot.manifest,
                        attempt.job.profile["scanner_version"],
                        project_key(run.project_id)["key_id"],
                    )
                    if bool(parsed) != (payload["exit_code"] == 10):
                        failure_code = "report_exit_mismatch"
                        raise ParseError("exit_report_mismatch")
                elif attempt.job.scanner == "codeql":
                    from .codeql_ci import parse_report, uncovered_languages

                    parsed = parse_report(report, run.snapshot, attempt.job.profile)
                    uncovered = uncovered_languages(run.snapshot.manifest)
                    coverage = "partial" if uncovered else "complete"
                    if uncovered:
                        diagnostic = "codeql_uncovered:" + ",".join(uncovered)
                elif attempt.job.scanner in {"osv", "checkov"}:
                    parsed, coverage = source_check_report(attempt.job, run.snapshot, report)
                    if payload["exit_code"] == 128 and (
                        attempt.job.profile.get("id") != "osv-offline-lockfiles-v2"
                        or parsed
                        or coverage != "complete"
                    ):
                        if parsed:
                            failure_code = "report_exit_mismatch"
                        raise ParseError("unverified_empty_inventory")
                    if bool(parsed) != (payload["exit_code"] == 1):
                        failure_code = "report_exit_mismatch"
                        raise ParseError("exit_report_mismatch")
                elif attempt.job.scanner == "syft":
                    from scanners.adapters.syft.parser import parse as parse_sbom

                    from .sbom_services import save_sbom

                    inventory = parse_sbom(
                        report, run.snapshot.manifest, attempt.job.profile["scanner_version"]
                    )
                    save_sbom(attempt.job, artifact, inventory, run.snapshot)
                    coverage = inventory["coverage"]
                elif attempt.job.scanner in {"grype", "trivy"}:
                    if attempt.job.scanner == "trivy":
                        from scanners.adapters.trivy.parser import parse as parse_vulnerabilities
                    else:
                        from scanners.adapters.grype.parser import parse as parse_vulnerabilities

                    from .models import SBOM

                    sbom = SBOM.objects.filter(
                        job_id=attempt.job.depends_on_id, artifact_id=attempt.job.input_artifact_id
                    ).first()
                    if sbom is None:
                        failure_code = "dependency_artifact_missing"
                        raise ParseError("dependency_artifact_missing")
                    components = list(sbom.components.values("ref", "name", "version", "purl"))
                    parsed, coverage = parse_vulnerabilities(
                        report,
                        components,
                        attempt.job.profile,
                        *(
                            [attempt.job.input_artifact.sha256]
                            if attempt.job.scanner == "trivy"
                            else []
                        ),
                    )
                    if sbom.coverage != "complete":
                        coverage = "partial"
                else:
                    raise ParseError("unsupported_scanner")
            except (ParseError, OSError, ValueError, zipfile.BadZipFile):
                outcome = "failed"
                parsed, coverage = [], "error"
                diagnostic = failure_code
        Project.objects.select_for_update().get(id=run.project_id)
        identities = Counter((x["rule_id"], x["path"], x["context_sha256"]) for x in parsed)
        for item in parsed:
            identity = (item["rule_id"], item["path"], item["context_sha256"])
            fingerprint = hashlib.sha256(
                json.dumps([str(run.project_id), *identity], separators=(",", ":")).encode()
            ).hexdigest()
            if attempt.job.scanner == "codeql":
                fingerprint = item["context_sha256"]
            ambiguous = identities[identity] > 1 and attempt.job.scanner not in {"grype", "trivy", "codeql"}
            candidates = Finding.objects.filter(
                project_id=run.project_id, fingerprint=fingerprint, ambiguous=False
            )
            finding = candidates.first() if not ambiguous and candidates.count() == 1 else None
            if finding is None:
                finding = Finding.objects.create(
                    project_id=run.project_id,
                    title=item["title"],
                    rule_id=item["rule_id"],
                    path=item["path"],
                    severity=item["severity"],
                    fingerprint=fingerprint,
                    fingerprint_version={
                        "gitleaks": "secret-hmac-v1",
                        "grype": "sca-component-v1",
                        "trivy": "sca-component-v1",
                        "osv": "sca-pypi-pin-v1",
                        "checkov": "iac-resource-v1",
                        "codeql": "codeql-v1",
                    }.get(attempt.job.scanner, "sast-v1"),
                    ambiguous=ambiguous,
                )
            elif attempt.job.scanner in SAST_SCANNERS:
                finding.severity = card_severity(finding.severity, item["severity"])
                finding.save(update_fields=["last_seen", "severity"])
            else:
                ranks = {"unknown": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
                if attempt.job.scanner in {"grype", "trivy", "osv"} and ranks.get(
                    item["severity"], 0
                ) > ranks.get(finding.severity, 0):
                    finding.severity = item["severity"]
                    finding.save(update_fields=["last_seen", "severity"])
                else:
                    finding.save(update_fields=["last_seen"])
            observation = Observation.objects.create(
                severity=item["severity"],
                attempt=attempt,
                artifact=artifact,
                result_index=item["result_index"],
                original_severity=item["original_severity"],
                location={
                    **({"cwes": [item["cwe"]]} if item.get("cwe") else {}),
                    **{
                        k: item[k]
                        for k in ("path", "start_line", "end_line", "rule_id", "context_sha256")
                    },
                    **item.get("metadata", {}),
                },
                provenance={
                    **(
                        {
                            "source_kind": "gitlab",
                            "commit_sha": run.snapshot.origin["commit_sha"],
                            "gitlab_project_id": str(run.snapshot.origin["remote_project_id"]),
                            "gitlab_web_url": run.snapshot.origin["web_url"],
                        }
                        if run.snapshot.origin.get("kind") == "gitlab"
                        else {"source_kind": "zip"}
                    ),
                    "scanner": attempt.job.scanner,
                    "engine": "OSS" if attempt.job.scanner == "semgrep" else attempt.job.scanner,
                    "scanner_version": attempt.job.profile["scanner_version"],
                    "image": attempt.job.profile["image"],
                    "platform": attempt.job.profile.get("platform", "unknown"),
                    "rules_sha256": attempt.job.profile["rules_sha256"],
                    "parser_version": attempt.job.profile.get("parser_version", PARSER_VERSION),
                    **(
                        {"redacted": "true", "key_id": project_key(run.project_id)["key_id"]}
                        if attempt.job.scanner == "gitleaks"
                        else {}
                    ),
                    **(
                        {
                            "sbom_artifact_sha256": attempt.job.input_artifact.sha256,
                            "database_sha256": attempt.job.profile["database_sha256"],
                            "database_built_at": attempt.job.profile["database_built_at"],
                            "database_schema": attempt.job.profile["database_schema"],
                        }
                        if attempt.job.scanner in {"grype", "trivy"}
                        else {}
                    ),
                    **({"database_sha256": attempt.job.profile["database_sha256"],
                        "database_built_at": attempt.job.profile["database_built_at"]}
                       if attempt.job.scanner == "osv" else {}),
                    "archive_sha256": run.snapshot.archive_sha256,
                    "report_sha256": artifact.sha256,
                    "run_id": str(run.id),
                    "job_id": str(attempt.job_id),
                    "attempt_id": str(attempt.id),
                    "snapshot_id": str(run.snapshot_id),
                },
            )
            Occurrence.objects.create(
                finding=finding, observation=observation, snapshot=run.snapshot
            )
            Evidence.objects.create(observation=observation, snippet=item["snippet"])
        attempt.status = "succeeded" if outcome == "completed" else outcome
        attempt.finalize_sha256 = digest
        attempt.exit_code = payload["exit_code"]
        if not diagnostic and outcome == "failed":
            diagnostic = runner_failure(attempt.job.scanner, payload["exit_code"])
        attempt.diagnostic_code = diagnostic
        attempt.finished_at = timezone.now()
        attempt.save(
            update_fields=[
                "status",
                "finalize_sha256",
                "exit_code",
                "diagnostic_code",
                "finished_at",
            ]
        )
        attempt.job.status = attempt.status
        attempt.job.coverage = coverage
        attempt.job.save(update_fields=["status", "coverage"])
        aggregate_run(run)
        from .finding_lifecycle import reconcile_run

        reconcile_run(run)
        return {"status": run.status, "run_id": str(run.id)}


def aggregate_run(run):
    """Caller holds run row lock. Never finalize while another job is unfinished."""
    if run.status in TERMINAL:
        return
    from .sbom_services import release_dependencies

    release_dependencies(run)
    jobs = list(ScannerJob.objects.filter(run=run))
    if any(job.status in {"blocked", "queued", "running", "collecting"} for job in jobs):
        status, coverage = ("running" if run.started_at else "queued"), "unknown"
    else:
        required = [job for job in jobs if job.required]
        if not required or any(job.status == "failed" for job in required):
            status, coverage = "failed", "error"
        elif any(job.status == "timed_out" for job in required):
            status, coverage = "timed_out", "error"
        elif any(job.status == "cancelled" for job in required):
            status, coverage = "cancelled", "partial"
        elif all(job.status == "succeeded" and job.coverage == "complete" for job in jobs):
            status, coverage = "completed", "complete"
        else:
            status = "partial"
            coverage = (
                "unsupported"
                if all(job.status == "succeeded" and job.coverage == "unsupported" for job in jobs)
                else "partial"
            )
    if (run.status, run.coverage) != (status, coverage):
        event(run, status, coverage)


def reap_expired(project_id=None, *, run_scope=None):
    if project_id is None and run_scope is None:
        from .dast import reap_expired as reap_dast

        reap_dast()
    now = timezone.now()
    ids = (
        JobAttempt.objects.filter(
            Q(lease_expires_at__lte=now) | Q(hard_deadline__lte=now),
            status__in=ACTIVE_ATTEMPTS,
        )
        .exclude(job__run__status__in=TERMINAL)
        .values_list("id", flat=True)
    )
    if run_scope:
        ids = ids.filter(job__run__in=ScanRun.objects.filter(**run_scope))
    if project_id is not None:
        ids = ids.filter(job__run__project_id=project_id)
    for attempt_id in list(ids):
        with transaction.atomic():
            attempt, run = locked_attempt(attempt_id)
            if (
                run.status in TERMINAL
                or attempt.status not in ACTIVE_ATTEMPTS
                or attempt.fencing_token != attempt.job.fencing_token
            ):
                continue
            if attempt.lease_expires_at > now and attempt.hard_deadline > now:
                continue
            # Only lost lease before hard deadline is retryable. Scanner/parser failure
            # and hard runtime timeout are terminal for this job.
            retry = (
                attempt.hard_deadline > now and attempt.attempt_number < attempt.job.max_attempts
            )
            attempt.status = "timed_out"
            attempt.diagnostic_code = (
                "lease_expired" if attempt.hard_deadline > now else "hard_deadline"
            )
            attempt.finished_at = timezone.now()
            attempt.save(update_fields=["status", "diagnostic_code", "finished_at"])
            attempt.job.status = "queued" if retry else "timed_out"
            attempt.job.coverage = "unknown" if retry else "error"
            attempt.job.save(update_fields=["status", "coverage"])
            OutboxEvent.objects.create(
                run=run,
                kind="job.retry" if retry else "job.expired",
                payload={"job_id": str(attempt.job_id), "status": attempt.job.status},
            )
            aggregate_run(run)


def cancel(user, run_id):
    with transaction.atomic():
        run = ScanRun.objects.select_for_update().get(id=run_id)
        authorize(user, run.project_id, "scan:run:static")
        if run.status not in TERMINAL:
            event(run, "cancelled", "partial")
            ScannerJob.objects.filter(run=run).exclude(
                status__in=["succeeded", "failed", "timed_out", "cancelled"]
            ).update(status="cancelled", coverage="partial")
            JobAttempt.objects.filter(job__run=run, status__in=ACTIVE_ATTEMPTS).update(
                status="cancelled", finished_at=timezone.now()
            )
            AuditEvent.objects.create(
                project=run.project, actor=user, action="run.cancelled", resource_id=run.id
            )
        return run
