from django.conf import settings
from django.contrib.auth import login, logout
from django.http import Http404
from django.middleware.csrf import get_token
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_protect
from rest_framework import serializers
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import effective_access, has_permission
from .models import Project, ScanRun
from .profile import semgrep_language_counts
from .project_folders import with_folder
from .project_languages import language_metadata, with_languages
from .services import accessible_projects, authorize, create_run, upload_snapshot


class SessionView(APIView):
    permission_classes = [AllowAny]

    def get(self, request):
        return Response(
            {
                "authenticated": request.user.is_authenticated,
                "csrf_token": get_token(request),
                "auth_mode": settings.AUTH_MODE,
                "oidc_enabled": bool(settings.OIDC_ISSUER),
            }
        )


@method_decorator(csrf_protect, name="dispatch")
class LoginView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        if settings.AUTH_MODE != "local":
            return Response({"detail": "Local password login is disabled"}, status=403)
        if not isinstance(request.data, dict):
            return Response({"detail": "Expected object"}, status=400)
        username = request.data.get("username")
        password = request.data.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            return Response({"detail": "Credentials required"}, status=400)
        if len(username) > 150 or len(password) > 4096:
            return Response({"detail": "Invalid credentials"}, status=403)
        from .password_login import check_credentials

        user, retry_after = check_credentials(request, username, password)
        if retry_after:
            return Response({"detail": "Слишком много попыток входа. Повторите позже."},
                            status=429, headers={"Retry-After": str(retry_after)})
        if user is None:
            return Response({"detail": "Invalid credentials"}, status=403)
        login(request, user)
        request.session["auth_source"] = "local"
        return Response({"authenticated": True, "csrf_token": get_token(request)})


class LogoutView(APIView):
    def post(self, request):
        from urllib.parse import urlencode

        oidc_session = request.session.get("auth_source") == "oidc"
        logout(request)
        result = {"authenticated": False}
        if oidc_session and settings.OIDC_ISSUER:
            result["logout_url"] = (
                settings.OIDC_ISSUER
                + "/protocol/openid-connect/logout?"
                + urlencode(
                    {
                        "client_id": settings.OIDC_CLIENT_ID,
                        "post_logout_redirect_uri": settings.FRONTEND_URL,
                    }
                )
            )
        return Response(result)


def project_metadata(user, project):
    access = effective_access(user, project)
    # List queries already include the placement. Creation and detail use a plain model.
    if not hasattr(project, "provider_percentages"):
        project = with_languages(with_folder(Project.objects)).get(pk=project.pk)
    return {
        "id": project.id,
        "name": project.name,
        "folder_path": project.folder_path,
        "folder_override": project.folder_override,
        "gitlab_path": project.repository_name,
        "technology_stack": project.technology_stack,
        **language_metadata(project),
        "team_name": project.team_name,
        "organization_id": project.organization_id,
        "group_id": project.group_id,
        **access,
    }


class ProjectList(APIView):
    def get(self, request):
        return Response(
            {
                "results": [
                    project_metadata(request.user, project)
                    for project in with_languages(with_folder(accessible_projects(request.user)))
                    .select_related("group")
                    .order_by("id")
                ]
            }
        )

    def post(self, request):
        from .project_services import create_project
        from .project_views import ProjectInput

        payload = ProjectInput(data=request.data)
        payload.is_valid(raise_exception=True)
        project = create_project(request.user, **payload.validated_data)
        return Response(project_metadata(request.user, project), status=201)


class SnapshotUpload(APIView):
    def post(self, request, project_id):
        authorize(request.user, project_id, "source:read")
        archive = request.FILES.get("archive")
        if archive is None:
            return Response({"detail": "archive required"}, status=400)
        snapshot = upload_snapshot(request.user, project_id, archive)
        return Response(
            {
                "id": snapshot.id,
                "archive_sha256": snapshot.archive_sha256,
                "file_count": len(snapshot.manifest),
            },
            status=201,
        )


class RunInput(serializers.Serializer):
    all_static = serializers.BooleanField(required=False)
    snapshot_id = serializers.UUIDField()
    semgrep_rules = serializers.ListField(child=serializers.CharField(max_length=120), required=False, allow_empty=False, max_length=1024)
    selected_scanners = serializers.ListField(child=serializers.CharField(), required=False, allow_empty=False, max_length=7)
    excluded_paths = serializers.ListField(child=serializers.CharField(max_length=200), required=False, max_length=20)

    def to_internal_value(self, data):
        if not isinstance(data, dict) or not set(data) <= {"snapshot_id", "selected_scanners", "excluded_paths", "semgrep_rules", "all_static"}:
            raise serializers.ValidationError({"non_field_errors": ["Unknown run option"]})
        return super().to_internal_value(data)


def scanner_profile_metadata(profile):
    by_language = semgrep_language_counts(profile)
    return {
        "id": profile.get("id", "unknown"),
        "languages": profile.get("languages", []),
        "rule_count": profile.get("rule_count"),
        **({"semgrep_language_counts": by_language} if by_language else {}),
        **({"semgrep_rules": profile["semgrep_rules"]} if "semgrep_rules" in profile else {}),
        "scanner_version": profile.get("scanner_version"),
        "rules_sha256": profile.get("rules_sha256"),
        "database_sha256": profile.get("database_sha256"),
        "database_built_at": profile.get("database_built_at"),
        "database_schema": profile.get("database_schema"),
    }


def source_origin(run):
    from .models import SourceSnapshot

    cached = run._state.fields_cache.get("snapshot")
    origin = (
        cached.origin
        if cached
        else SourceSnapshot.objects.filter(id=run.snapshot_id)
        .values_list("origin", flat=True)
        .first()
    )
    return origin or {"kind": "zip"}


def run_metadata(run):
    return {
        "id": run.id,
        "project_id": run.project_id,
        "snapshot_id": run.snapshot_id,
        "source": source_origin(run),
        "status": run.status,
        "coverage": run.coverage,
        "created_at": run.created_at,
        "started_at": run.started_at,
        "finished_at": run.finished_at,
        "blocked_reason": "scanner_runtime_unverified" if run.status == "pending" else None,
        "scanner_profile": scanner_profile_metadata(run.profile),
        **({"static_plan": run.profile["static_plan"]} if "static_plan" in run.profile else {}),
        "analysis_scope": run.profile.get("analysis_scope", "full"),
    }


class RunCreate(APIView):
    def post(self, request, project_id):
        authorize(request.user, project_id, "scan:run:static")
        payload = RunInput(data=request.data)
        payload.is_valid(raise_exception=True)
        run, created = create_run(
            request.user,
            project_id,
            payload.validated_data["snapshot_id"],
            request.headers.get("Idempotency-Key"),
            all_static=payload.validated_data.get("all_static", False),
            semgrep_rules=payload.validated_data.get("semgrep_rules"),
            selected_scanners=payload.validated_data.get("selected_scanners"),
            excluded_paths=payload.validated_data.get("excluded_paths"),
        )
        return Response(run_metadata(run), status=201 if created else 200)


def input_summary(manifest):
    """Describe the stored file types, independently of scanner applicability."""
    if not manifest or not all(
        isinstance(row, dict) and isinstance(row.get("path"), str) and row["path"]
        for row in manifest
    ):
        return None
    js = {"js", "jsx", "ts", "tsx", "mjs", "cjs", "mts", "cts", "es", "es6"}
    markup = {"vue", "html", "htm", "xhtm", "xhtml"}
    readmes = {"readme", "readme.md", "readme.rst", "readme.txt", "readme.markdown"}
    docs = {"md", "markdown", "rst"}
    scripts = pages = 0
    documentation_only = True
    for row in manifest:
        name = row["path"].rsplit("/", 1)[-1].lower()
        stem, _, suffix = name.rpartition(".")
        extension = suffix if stem else ""
        scripts += extension in js
        pages += extension in markup
        documentation_only &= name in readmes or extension in docs
    return {
        "file_count": len(manifest),
        "documentation_only": documentation_only,
        "readme_only": len(manifest) == 1 and name in readmes,
        "javascript_files": scripts,
        "markup_files": pages,
    }


class RunDetail(APIView):
    def get(self, request, id):
        run = (
            ScanRun.objects.filter(id=id, project__in=accessible_projects(request.user))
            .select_related("snapshot")
            .defer("snapshot__manifest")
            .first()
        )
        if run is None or run.snapshot.project_id != run.project_id:
            raise Http404
        result = run_metadata(run)
        # A manual run can record inapplicable stages without a CI pipeline.
        # Only return known engine names, never the runner configuration.
        excluded = run.profile.get("ci_not_applicable")
        if isinstance(excluded, list):
            result["not_applicable_scanners"] = [
                name for name in ("codeql", "osv", "checkov") if name in excluded
            ]
        # Explain historical coverage from the saved snapshot, without exposing
        # file names or recalculating applicability with today's rules.
        if (
            run.status in {"partial", "failed"}
            and has_permission(request.user, run.project, "source:read")
            and isinstance(run.snapshot.manifest, list)
        ):
            if run.status == "partial":
                result["snapshot_file_count"] = len(run.snapshot.manifest)
            summary = input_summary(run.snapshot.manifest)
            if summary:
                result["input_summary"] = summary
        if run.snapshot.origin.get("kind") == "gitlab":
            from .ci import pipeline_progress

            progress = pipeline_progress(run)
            if progress:
                result["ci"] = progress
        return Response(result)


class RunList(APIView):
    def get(self, request, project_id):
        authorize(request.user, project_id)
        runs = ScanRun.objects.filter(project_id=project_id).order_by("-created_at")[:100]
        return Response({"results": [run_metadata(run) for run in runs]})

    def post(self, request, project_id):
        return RunCreate().post(request, project_id)


class RunCancel(APIView):
    def post(self, request, id):
        from .execution import cancel

        if not ScanRun.objects.filter(
            id=id, project__in=accessible_projects(request.user)
        ).exists():
            raise Http404
        return Response(run_metadata(cancel(request.user, id)))


class FindingList(APIView):
    def get(self, request, project_id):
        import uuid

        from django.db.models import Q

        from . import sast_focus
        from .dashboard import finding_metadata
        from .models import Finding, Observation

        authorize(request.user, project_id)
        query = Finding.objects.filter(project_id=project_id).order_by("id")
        # A finding may recur under different scanners, severities and CWEs. Keep
        # run filters on one observation and use the same scope for the result rows.
        observations = None
        focus = request.query_params.get("sast_focus")
        if focus and focus not in sast_focus.FOCUS:
            raise serializers.ValidationError("Invalid sast_focus")
        run_id = request.query_params.get("run_id")
        if run_id:
            try:
                observations = Observation.objects.filter(
                    attempt__job__run_id=uuid.UUID(run_id),
                    attempt__job__run__project_id=project_id,
                )
            except ValueError:
                raise serializers.ValidationError("Invalid run_id") from None
        sources = {
            "sast": ("semgrep", "codeql"),
            "sca": ("grype", "trivy", "osv"),
            "iac": ("checkov",),
            "secrets": ("gitleaks",),
        }
        choices = {
            "severity": {"critical", "high", "medium", "low", "info", "unknown"},
            "status": set(Finding.Status.values),
            "disposition": {"active", "false_positive"},
            "scanner": {
                "semgrep",
                "gitleaks",
                "grype",
                "syft",
                "trivy",
                "osv",
                "checkov",
                "codeql",
                "nuclei",
                "zap",
            },
            "source": {*sources, "dast"},
        }
        for name, allowed in choices.items():
            value = request.query_params.get(name)
            if not value:
                continue
            if value not in allowed:
                raise serializers.ValidationError("Invalid " + name)
            if name in {"scanner", "source"}:
                if focus:
                    # Apply both alongside the focus predicate to avoid matching
                    # a different scanner on the same card.
                    continue
                scanners = sources.get(value, (value,))
                if observations is not None:
                    observations = observations.filter(attempt__job__scanner__in=scanners)
                elif value == "dast":
                    query = query.filter(dynamic_occurrences__isnull=False).distinct()
                elif value in {"nuclei", "zap"}:
                    query = query.filter(dynamic_occurrences__run__scanner=value).distinct()
                else:
                    criterion = Q(occurrence__observation__attempt__job__scanner__in=scanners)
                    if "codeql" in scanners:
                        criterion |= Q(codeql_locations__isnull=False)
                    query = query.filter(criterion).distinct()
            elif name == "severity" and observations is not None:
                observations = observations.filter(severity=value)
            else:
                query = query.filter(**{name: value})
        if focus:
            criterion = sast_focus.focus_filter(
                focus,
                scanner=request.query_params.get("scanner"),
                scoped=observations is not None,
            )
            if request.query_params.get("source") not in (None, "", "sast"):
                query = query.none()
            elif observations is not None:
                observations = observations.filter(criterion)
            else:
                query = query.filter(criterion)
        active_only = request.query_params.get("active_only")
        if active_only not in (None, "true", "false"):
            raise serializers.ValidationError("Invalid active_only")
        if active_only == "true":
            query = query.exclude(Q(status="resolved") | Q(disposition="false_positive"))
        search = request.query_params.get("q", "").strip()
        if len(search) > 200:
            raise serializers.ValidationError("Search is too long")
        if search:
            if observations is not None:
                cwes = Q(
                    id__in=observations.filter(location__cwes__icontains=search).values(
                        "occurrence__finding_id"
                    )
                )
            else:
                cwes = Q(codeql_locations__cwes__icontains=search) | Q(
                    occurrence__observation__location__cwes__icontains=search
                )
            query = query.filter(
                Q(title__icontains=search)
                | Q(path__icontains=search)
                | Q(rule_id__icontains=search)
                | cwes
            ).distinct()
        if observations is not None:
            query = query.filter(id__in=observations.values("occurrence__finding_id"))
        cursor = request.query_params.get("cursor")
        if cursor:
            try:
                query = query.filter(id__gt=uuid.UUID(cursor))
            except ValueError:
                raise serializers.ValidationError("Invalid cursor") from None
        rows = list(query[:101])
        return Response(
            {
                "results": finding_metadata(rows[:100], observations=observations),
                "next_cursor": str(rows[99].id) if len(rows) > 100 else None,
            }
        )


class FindingDetail(APIView):
    def get(self, request, id):
        import yaml
        from django.db.models import F

        from scanners.adapters.semgrep.parser import (
            POLICY_SHA256,
            RULE_CONDITIONS,
            RULE_MATCH_KINDS,
            RULES,
        )

        from .finding_evidence import occurrence_history
        from .models import Finding

        finding = Finding.objects.filter(
            id=id, project__in=accessible_projects(request.user)
        ).first()
        if finding is None:
            raise Http404
        can_source = has_permission(request.user, finding.project, "source:read")
        raw_run = request.query_params.get("evidence_run_id")
        run_id = serializers.UUIDField().run_validation(raw_run) if raw_run else None
        history = finding.occurrence_set.select_related(
            "observation__artifact", "observation__evidence", "snapshot"
        ).annotate(recorded_run_id=F("observation__attempt__job__run_id"))
        occurrences = occurrence_history(history, finding.project_id, run_id)
        details = []
        conditions = {}
        source_cache = {}
        for occurrence in occurrences:
            obs = occurrence.observation
            row = {
                "id": occurrence.id,
                "snapshot_id": occurrence.snapshot_id,
                "observation_id": obs.id,
                "provenance": {**obs.provenance, "run_id": str(occurrence.recorded_run_id)},
                "location": obs.location,
            }
            rule = obs.location.get("rule_id")
            if (
                obs.provenance.get("scanner") == "semgrep"
                and obs.provenance.get("rules_sha256") == POLICY_SHA256
                and isinstance(rule, str)
                and rule in RULES
            ):
                row["rule_basis"] = {"kind": RULE_MATCH_KINDS[rule], "message": RULES[rule][0]}
                if can_source:
                    # Display the pinned policy, never text or substitutions from a report.
                    if rule not in conditions:
                        conditions[rule] = yaml.safe_dump(RULE_CONDITIONS[rule], sort_keys=False, allow_unicode=True)
                    row["rule_basis"]["condition"] = conditions[rule]
            if can_source:
                row["snippet"] = obs.evidence.snippet
                row["report_id"] = obs.artifact_id
                if obs.provenance.get("scanner") not in {"grype", "trivy"}:
                    from .finding_source import context

                    source = context(occurrence.snapshot, (obs.location.get("path") or finding.path),
                                     obs.location.get("start_line"), obs.location.get("end_line"), source_cache)
                    if source:
                        row["source_context"] = source
            details.append(row)
        codeql = []
        for location in finding.codeql_locations.select_related("job__snapshot").order_by("-created_at")[:100]:
            item = {
                "observation_id": location.id,
                "snapshot_id": location.job.snapshot_id,
                "start_line": location.start_line,
                "cwes": location.cwes,
            }
            if can_source:
                from .finding_source import context

                item["source_context"] = context(location.job.snapshot, finding.path, location.start_line,
                                                 location.start_line, source_cache)
            codeql.append(item)
        return Response(
            {
                "id": finding.id,
                "project_id": finding.project_id,
                "title": finding.title,
                "severity": finding.severity,
                "rule_id": finding.rule_id,
                "path": finding.path,
                "ambiguous": finding.ambiguous,
                "status": finding.status,
                "disposition": finding.disposition,
                "triage_revision": finding.triage_revision,
                "can_triage": has_permission(request.user, finding.project, "finding:triage"),
                "occurrences": details,
                "codeql": codeql,
                "dynamic": [
                    {
                        "id": o.id,
                        "template_id": o.template_id,
                        "run_id": o.run_id,
                        "target_id": o.run.target_id,
                        "target_revision": o.run.target_revision,
                        "scanner": o.run.scanner,
                        "endpoint": o.endpoint,
                        "method": o.method,
                        "cwe": o.cwe,
                        "description": o.description,
                        "remediation": o.remediation,
                        "evidence": o.evidence,
                        "deployment_provenance": o.evidence.get("deployment_provenance", "unknown"),
                    }
                    for o in finding.dynamic_occurrences.select_related("run").order_by(
                        "-created_at"
                    )[:100]
                ],
            }
        )


class ArtifactDownload(APIView):
    def get(self, request, id):
        from django.http import FileResponse

        from .models import Artifact, SourceSnapshot
        from .storage import MAX_REPORT, MAX_SOURCE, store

        artifact = Artifact.objects.select_related("attempt__job__run").filter(id=id).first()
        if artifact:
            project_id = artifact.attempt.job.run.project_id
            scanner = artifact.attempt.job.scanner
            key, filename = artifact.object_key, scanner + (".sarif" if scanner == "codeql" else ".json")
        else:
            snapshot = SourceSnapshot.objects.filter(id=id).first()
            if snapshot is None:
                raise Http404
            project_id, key, filename = snapshot.project_id, snapshot.object_key, "source.zip"
        authorize(request.user, project_id, "source:read")
        try:
            source = store().open(key, MAX_SOURCE if filename.endswith(".zip") else MAX_REPORT)
        except FileNotFoundError:
            raise Http404 from None
        return FileResponse(source, as_attachment=True, filename=filename)


class RunJobs(APIView):
    def get(self, request, id):
        from .job_progress import job_finding_counts, last_heartbeat, run_progress, semgrep_coverage
        from .models import Artifact, ScannerJob

        run = ScanRun.objects.filter(id=id, project__in=accessible_projects(request.user)).first()
        if run is None:
            raise Http404
        can_download = has_permission(request.user, run.project, "source:read")
        progress = run_progress(run)
        counters = semgrep_coverage(run)
        reports = {}
        for attempt_id, report_id, created in Artifact.objects.filter(
            attempt__job__run=run
        ).values_list("attempt_id", "id", "created_at"):
            if can_download:
                reports[attempt_id] = report_id
            progress[str(attempt_id)].append({"stage": "report_received", "timestamp": created})
        rows = list(
            ScannerJob.objects.filter(run=run)
            .prefetch_related("attempts")
            .select_related("input_artifact")
            .order_by("created_at", "id")
        )
        counts = job_finding_counts(run) if any(j.status == "succeeded" for j in rows) else {}
        jobs = []
        for job in rows:
            attempts = [
                {
                    "id": attempt.id,
                    "attempt_number": attempt.attempt_number,
                    "report_id": reports.get(attempt.id),
                    "started_at": attempt.created_at,
                    "last_heartbeat_at": last_heartbeat(attempt),
                    "progress": progress[str(attempt.id)],
                    **(
                        {"semgrep_coverage": counters[str(attempt.id)]}
                        if job.scanner == "semgrep" and attempt.status == "succeeded"
                        and str(attempt.id) in counters
                        else {}
                    ),
                    "status": attempt.status,
                    "exit_code": attempt.exit_code,
                    "diagnostic_code": attempt.diagnostic_code,
                    "lease_expires_at": attempt.lease_expires_at,
                    "hard_deadline": attempt.hard_deadline,
                    "finished_at": attempt.finished_at,
                }
                for attempt in sorted(job.attempts.all(), key=lambda a: a.attempt_number)
            ]
            jobs.append(
                {
                    "id": job.id,
                    "scanner": job.scanner,
                    "status": job.status,
                    "coverage": job.coverage,
                    **(
                        {"severity_counts": counts[job.id]}
                        if job.status == "succeeded"
                        and job.coverage in {"complete", "partial"}
                        and job.scanner not in {"syft", "sbom-import"}
                        else {}
                    ),
                    "required": job.required,
                    "depends_on": job.depends_on_id,
                    "input_artifact_sha256": job.input_artifact.sha256
                    if job.input_artifact_id
                    else None,
                    "diagnostic_code": job.diagnostic_code,
                    "scanner_profile": scanner_profile_metadata(job.profile),
                    "max_attempts": job.max_attempts,
                    "attempt": attempts[-1] if attempts else None,
                    "attempts": attempts,
                }
            )
        return Response({"results": jobs})
