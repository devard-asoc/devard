import hashlib
import json
import tempfile
import uuid
from pathlib import Path

from django.conf import settings
from django.db import transaction
from django.http import Http404
from rest_framework.exceptions import APIException, ValidationError

from scanners.adapters.semgrep.languages import PROFILE_ID

from .archive import InvalidArchive, Limits, inspect_zip
from .authorization import accessible_projects, authorize, require_all_static  # noqa: F401
from .models import (
    AuditEvent,
    OutboxEvent,
    Project,
    ScannerJob,
    ScanRun,
    SourceSnapshot,
)
from .profile import ProfileUnavailable, active_profile, gitleaks_profile, inventory_profile
from .repository_languages import snapshot_percentages
from .scan_options import exclusions, selected_rules, selection
from .storage import store


class Conflict(APIException):
    status_code = 409
    default_detail = "Idempotency key is already bound to another request"


def upload_snapshot(user, project_id, upload):
    project = authorize(user, project_id, "source:read")
    root = Path(settings.ARTIFACT_ROOT)
    quarantine = root / "quarantine"
    quarantine.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = f"snapshots/{uuid.uuid4().hex}.zip"
    stored = False
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=quarantine, delete=False) as target:
            temporary = Path(target.name)
            digest = hashlib.sha256()
            size = 0
            for chunk in upload.chunks():
                size += len(chunk)
                if size > Limits().compressed:
                    raise ValidationError("Upload size limit exceeded")
                digest.update(chunk)
                target.write(chunk)
        try:
            manifest = inspect_zip(temporary)
        except InvalidArchive as exc:
            raise ValidationError(exc.details or str(exc)) from exc
        store().put_file(key, temporary)
        stored = True
        with transaction.atomic():
            # Recheck access after potentially lengthy validation.
            authorize(user, project_id, "source:read")
            snapshot = SourceSnapshot.objects.create(
                project=project,
                uploaded_by=user,
                archive_sha256=digest.hexdigest(),
                object_key=key,
                manifest=manifest,
                language_percentages=snapshot_percentages(manifest),
            )
            AuditEvent.objects.create(
                project=project, actor=user, action="snapshot.created", resource_id=snapshot.id
            )
        return snapshot
    except BaseException:
        if stored:
            store().delete(key)
        raise
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)


def standard_profiles(project_id):
    """Resolve unconditional profiles. OSV and Checkov need the actual manifest."""
    trivy_enabled = (
        "*" in settings.TRIVY_PROJECT_IDS or str(project_id) in settings.TRIVY_PROJECT_IDS
    )
    profile = active_profile()
    secrets = gitleaks_profile() if profile else None
    sbom = inventory_profile("syft") if profile else None
    grype = inventory_profile("grype") if sbom else None
    trivy = inventory_profile("trivy") if trivy_enabled else None
    if trivy_enabled and (not profile or not sbom or not trivy):
        raise ValidationError("Enabled Trivy requires verified Semgrep, Syft and Trivy profiles")
    return profile, secrets, sbom, grype, trivy


def check_import_profiles(project_id):
    """Fail before downloading a repository. create_run still revalidates at admission."""
    try:
        profile, *_ = standard_profiles(project_id)
    except ValidationError:
        raise ProfileUnavailable(
            "Для Trivy требуются проверенные профили Semgrep, Syft и Trivy."
        ) from None
    if not profile:
        raise ProfileUnavailable("Не настроен проверенный профиль Semgrep.")


STATIC_SCANNERS = ("semgrep", "gitleaks", "syft", "grype", "trivy", "osv", "checkov", "codeql", "sonar")


def record_static_plan(run):
    """Freeze admission decisions only. ScannerJob and SonarSubmission track progress."""
    from . import codeql_ci, sonar_execution

    decisions = dict.fromkeys(STATIC_SCANNERS, "not_configured")
    if codeql_ci.all_private():
        decisions["codeql"] = "private_only"
    for name in run.profile.get("ci_not_applicable", []):
        decisions[name] = "not_applicable"
    for name in run.jobs.values_list("scanner", flat=True):
        decisions[name] = "scheduled"
    decisions["sonar"] = sonar_execution.schedule_for_owner(run)
    run.profile["static_plan"] = [
        {"scanner": name, "status": status} for name, status in decisions.items()
    ]
    run.save(update_fields=["profile"])
    AuditEvent.objects.create(
        project=run.project, actor=run.created_by, action="run.all_static_requested", resource_id=run.id
    )


def create_run(
    user,
    project_id,
    snapshot_id,
    key,
    selected_scanners=None,
    excluded_paths=None,
    semgrep_rules=None,
    *,
    ci=False,
    all_static=False,
):
    if not key or len(key) > 128:
        raise ValidationError("Idempotency-Key required, maximum 128 characters")
    custom = any(value is not None for value in (selected_scanners, excluded_paths, semgrep_rules))
    try:
        requested = selection(selected_scanners) if selected_scanners is not None else None
        rules = selected_rules(semgrep_rules) if semgrep_rules is not None else None
        excluded = exclusions(excluded_paths or [])
    except ValueError as exc:
        raise ValidationError(str(exc)) from exc
    payload = {"snapshot_id": str(snapshot_id)}
    if all_static:
        if custom:
            raise ValidationError("Полный запуск не допускает выбор отдельных сканеров, правил или исключений.")
        payload["all_static"] = True
    if ci:
        if custom:
            raise ValidationError("CI uses the complete project scanner policy")
        payload["ci"] = True
    if custom:
        payload.update(selected_scanners=requested, excluded_paths=excluded)
    if rules is not None:
        payload["semgrep_rules"] = rules
    request_hash = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    with transaction.atomic():
        authorize(user, project_id, "scan:run:static")
        # Serialize creation within a project, including concurrent key replays.
        project = Project.objects.select_for_update().get(id=project_id)
        if all_static:
            require_all_static(user, project)
        previous = ScanRun.objects.filter(project=project, idempotency_key=key).first()
        if previous:
            if previous.created_by_id != user.id or previous.request_sha256 != request_hash:
                raise Conflict()
            return previous, False
        snapshot = SourceSnapshot.objects.filter(project=project, id=snapshot_id).first()
        if snapshot is None:
            raise Http404
        if all_static and (
            snapshot.origin.get("kind", "zip") not in {"zip", "gitlab"}
            or snapshot.origin.get("merge_request")
        ):
            raise ValidationError("Для полного запуска нужен ZIP с исходниками или ветка GitLab.")
        if ci and snapshot.origin.get("kind") != "gitlab":
            raise ValidationError("CI requires an imported GitLab snapshot")
        if custom and snapshot.origin.get("kind", "zip") != "zip":
            if snapshot.origin.get("kind") != "gitlab" or not requested or not set(requested) <= {"osv", "checkov"}:
                raise ValidationError("Supplementary GitLab snapshots support OSV and Checkov only")
        trivy_enabled = ("*" in settings.TRIVY_PROJECT_IDS or str(project_id) in settings.TRIVY_PROJECT_IDS)
        if trivy_enabled and not settings.TRIVY_PROFILE:
            raise ValidationError("Enabled Trivy profile is unavailable")
        source_profiles = {}
        ci_required = []
        ci_not_applicable = []
        if ci or all_static or (not custom and settings.CODEQL_CI_PROJECTS == {"*"}):
            from . import codeql_ci
            from .source_scope import source_paths

            if (
                codeql_ci.all_private()
                and snapshot.origin.get("kind") == "gitlab"
                and snapshot.origin.get("visibility") not in ("private", "internal", "public")
            ):
                raise ValidationError("GitLab repository visibility is unverified")
            if codeql_ci.enabled(project_id, snapshot.origin):
                if codeql_ci.languages_for(snapshot.manifest):
                    ci_required.append("codeql")
                else:
                    ci_not_applicable.append("codeql")
            if ("*" in settings.SOURCE_CHECK_PROJECT_IDS or str(project_id) in settings.SOURCE_CHECK_PROJECT_IDS):
                for scanner in ("checkov", "osv"):
                    if not source_paths(scanner, snapshot):
                        ci_not_applicable.append(scanner)
                        continue
                    source_profile = inventory_profile(scanner)
                    if source_profile is None:
                        raise ValidationError(f"Missing required CI scanner profile: {scanner}")
                    ci_required.append(scanner)
                    revision = "v2" if source_profile.get("id", "").endswith("-v2") else "v1"
                    source_profiles[scanner] = {**source_profile, "parser_version": f"{scanner}-ci-{revision}"}
        if custom:
            wanted = set(
                requested
                or ["semgrep", "gitleaks", "syft", "grype"] + (["trivy"] if trivy_enabled else [])
            )
            if wanted & {"grype", "trivy"}:
                wanted.add("syft")
            if wanted & {"osv", "checkov"} and not ("*" in settings.SOURCE_CHECK_PROJECT_IDS or str(project_id) in settings.SOURCE_CHECK_PROJECT_IDS):
                raise ValidationError("OSV and Checkov are not enabled for this project")
            if "trivy" in wanted and not trivy_enabled:
                raise ValidationError("Trivy is not enabled for this project")
            profiles = {
                name: (
                    active_profile()
                    if name == "semgrep"
                    else gitleaks_profile()
                    if name == "gitleaks"
                    else inventory_profile(name)
                )
                for name in wanted
            }
            source_profiles = {name: profiles[name] for name in wanted & {"osv", "checkov"}}
            if any(value is None for value in profiles.values()):
                raise ValidationError("Every selected scanner requires a verified active profile")
            if rules and "semgrep" not in wanted:
                raise ValidationError("Ruleset selection requires Semgrep")
            if excluded and "semgrep" not in wanted:
                raise ValidationError("Path exclusions apply to Semgrep only; select Semgrep")
            profile = profiles.get("semgrep")
            secrets_profile = profiles.get("gitleaks")
            sbom_profile = profiles.get("syft")
            vulnerability_profile = profiles.get("grype")
            trivy_profile = profiles.get("trivy")
        else:
            profile, secrets_profile, sbom_profile, vulnerability_profile, trivy_profile = (
                standard_profiles(project_id)
            )
        if all_static and not profile:
            raise ProfileUnavailable("Не настроен проверенный профиль Semgrep.")
        run_profile = dict(profile or {"id": PROFILE_ID, "runtime_ready": False})
        if ci or ci_required or ci_not_applicable:
            run_profile.update(ci_required_scanners=ci_required, ci_not_applicable=ci_not_applicable)
            if "codeql" in ci_not_applicable and (skipped := codeql_ci.uncovered_languages(snapshot.manifest)):
                run_profile["ci_not_applicable_reasons"] = {
                    "codeql": "Профиль CodeQL неприменим к исходникам " + ", ".join(skipped)
                }
        if custom:
            if not profile:
                run_profile = {"id": "preliminary-static-v1", "runtime_ready": True}
            run_profile.update(
                analysis_scope="preliminary",
                preliminary=True,
                requested_scanners=requested,
                selected_scanners=sorted(wanted),
                excluded_paths=excluded,
            )
            if profile:
                profile = {**profile, "excluded_paths": excluded}
                if rules is not None:
                    profile.update(semgrep_rules=rules, rule_count=len(rules))
                    run_profile.update(semgrep_rules=rules, rule_count=len(rules))
        if snapshot.origin.get("merge_request"):
            run_profile.update(analysis_scope="preliminary", preliminary=True)
        if snapshot.origin.get("historical"):
            run_profile.update(analysis_scope="historical", preliminary=True)
        if settings.ORCHESTRATION not in {"legacy", "temporal"}:
            raise ValidationError("Unknown orchestration backend")
        temporal = settings.ORCHESTRATION == "temporal" and bool(profile or custom)
        run = ScanRun.objects.create(
            orchestration="temporal" if temporal else "legacy",
            project=project,
            snapshot=snapshot,
            created_by=user,
            idempotency_key=key,
            request_sha256=request_hash,
            profile=run_profile,
            status="preparing" if temporal else ("queued" if profile or custom else "pending"),
        )
        # Pending until a verified image/rules profile is configured; no fake progress.
        if profile or not custom:
            ScannerJob.objects.create(
                run=run,
                profile=profile or {},
                max_attempts=2,
                status="blocked" if temporal or not profile else "queued",
            )
        if secrets_profile:
            ScannerJob.objects.create(
                run=run,
                scanner="gitleaks",
                profile=secrets_profile,
                max_attempts=2,
                status="blocked" if temporal else "queued",
            )
        if sbom_profile:
            sbom_job = ScannerJob.objects.create(
                run=run,
                scanner="syft",
                profile=sbom_profile,
                max_attempts=2,
                status="blocked" if temporal else "queued",
            )
        if vulnerability_profile:
            ScannerJob.objects.create(
                run=run,
                scanner="grype",
                depends_on=sbom_job,
                profile=vulnerability_profile,
                max_attempts=2,
                status="blocked",
            )
        if trivy_profile:
            ScannerJob.objects.create(
                run=run,
                scanner="trivy",
                depends_on=sbom_job,
                profile=trivy_profile,
                max_attempts=2,
                required=True,
                status="blocked",
            )
        for scanner, source_profile in sorted(source_profiles.items()):
            ScannerJob.objects.create(
                run=run, scanner=scanner, profile=source_profile, max_attempts=2,
                status="blocked" if temporal else "queued",
            )
        if "codeql" in ci_required:
            codeql_ci.enqueue(run, temporal)
        if all_static:
            record_static_plan(run)
        OutboxEvent.objects.create(run=run, kind="run.created", payload={"status": run.status})
        AuditEvent.objects.create(
            project=project, actor=user, action="run.created", resource_id=run.id
        )
        return run, True
