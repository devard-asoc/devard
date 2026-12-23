"""Explain findings using recorded observations and explicit analyst assessments."""

from datetime import timedelta

from django.db.models import Q
from django.http import Http404
from rest_framework import serializers
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import accessible_projects, has_permission
from .codeql_findings import personal_result, recorded_rating
from .finding_assessment import metadata as assessment_metadata
from .finding_evidence import artifact_json, codeflows, dependency, sbom_chain, semgrep_flows
from .finding_guidance import guidance, knowledge
from .models import Finding
from .sast_policy import VERSION as SAST_VERSION
from .sast_policy import semgrep_rating


def priority(finding, assessment, policy=None):
    from .triage_policies import DEFAULT

    policy = policy or DEFAULT
    weights = policy["weights"]
    factors = [
        {
            "name": "Критичность " + finding.severity.upper(),
            "points": policy["severity"].get(finding.severity, 0),
            "source": "scanner",
        }
    ]
    for field, value, name, points in [
        ("environment", "production", "Рабочее окружение", weights["production"]),
        ("exposure", "external", "Внешняя доступность", weights["external"]),
        ("business_impact", "critical", "Критичный сервис", weights["critical_service"]),
        ("reachability", "reachable", "Достижимость подтверждена аналитиком", weights["reachable"]),
    ]:
        if assessment[field] == value:
            factors.append({"name": name, "points": points, "source": "analyst"})
    if finding.fingerprint_version == "secret-hmac-v1":
        factors.append(
            {
                "name": "Обнаружен потенциальный секрет",
                "points": weights["secret"],
                "source": "scanner",
            }
        )
    unknown = [
        field
        for field in ["environment", "exposure", "business_impact", "reachability", "confidence"]
        if assessment[field] == "unknown"
    ]
    active = finding.status != "resolved" and finding.disposition == "active"
    return {
        "score": min(100, sum(item["points"] for item in factors)) if active else 0,
        "scale": "triage-queue-v1",
        "factors": factors,
        "unknown": unknown,
        "active": active,
        "severity_unknown": finding.severity == "unknown",
    }


def origin_metadata(snapshot):
    origin = snapshot.origin
    return {
        "snapshot_id": str(snapshot.id),
        "kind": origin.get("kind", "zip"),
        "commit_sha": origin.get("commit_sha"),
        "ref": origin.get("ref"),
        "repository": origin.get("web_url"),
        "merge_request": origin.get("merge_request"),
        "observed_as": "evidence",
    }


def enrich(finding, user, *, evidence_run_id=None):
    can_source = has_permission(user, finding.project, "source:read")
    assessment = assessment_metadata(finding, user)
    from .triage_policies import effective

    active_policy = effective(finding.project)
    sla_days = active_policy["data"]["sla_days"].get(finding.severity)
    history = finding.occurrence_set.select_related(
        "snapshot", "observation__attempt__job__run", "observation__artifact"
    )
    ordering = ["-created_at", "-observation_id"]
    if evidence_run_id:
        # Choose the requested evidence before the history limit and per-scanner
        # deduplication. The card, triage and original discovery remain project-wide.
        history = history.annotate(
            preferred=Q(
                observation__attempt__job__run_id=evidence_run_id,
                observation__attempt__job__run__project_id=finding.project_id,
            )
        )
        ordering.insert(0, "-preferred")
    occurrences = list(history.order_by(*ordering)[:100])
    if evidence_run_id and (not occurrences or not occurrences[0].preferred):
        raise Http404
    cwes, scanners, evidence, flows, dependencies, coverage, origins = (
        set(),
        set(),
        [],
        [],
        [],
        [],
        [],
    )
    seen_scanners, seen_runs = set(), set()
    for occurrence in occurrences:
        obs = occurrence.observation
        scanner = obs.provenance.get("scanner", obs.attempt.job.scanner)
        scanners.add(scanner)
        cwes.update(item for item in obs.location.get("cwes", []) if isinstance(item, str))
        if scanner in seen_scanners:
            continue
        seen_scanners.add(scanner)
        run, profile = obs.attempt.job.run, obs.attempt.job.profile
        evidence.append(
            {
                "scanner": scanner,
                "version": profile.get("scanner_version"),
                "severity": obs.severity,
                "rule": obs.location.get("rule_id", finding.rule_id),
                "observation_id": str(obs.id),
                "snapshot_id": str(occurrence.snapshot_id),
                "run_id": str(run.id),
                "run_url": "/scan-runs/" + str(run.id),
                "observed_at": occurrence.created_at,
                "verification": obs.location.get("verification", "scanner-claimed"),
                "database_built_at": obs.provenance.get("database_built_at"),
                "database_sha256": obs.provenance.get("database_sha256"),
            }
        )
        report = {}
        if can_source and scanner in {"codeql", "semgrep"}:
            report = artifact_json(obs.artifact)
        if scanner == "codeql":
            evidence[-1]["sast"] = (
                obs.location.get("sast")
                or recorded_rating(report, obs.result_index, finding.rule_id)
                or {"policy": SAST_VERSION, "source": "recorded"}
            )
        elif scanner == "semgrep":
            evidence[-1]["sast"] = obs.location.get("sast") or semgrep_rating(
                finding.rule_id, obs.original_severity, obs.provenance.get("rules_sha256")
            )
        if can_source:
            extracted = (
                codeflows(report, obs.result_index, occurrence.snapshot.manifest)
                if scanner == "codeql"
                else semgrep_flows(report, obs.result_index, occurrence.snapshot.manifest)
                if scanner == "semgrep"
                else []
            )
            if scanner == "semgrep":
                raw_results = report.get("results", [])
                if 0 <= obs.result_index < len(raw_results):
                    confidence = str(
                        raw_results[obs.result_index]
                        .get("extra", {})
                        .get("metadata", {})
                        .get("confidence", "unknown")
                    ).lower()
                    evidence[-1]["confidence"] = (
                        confidence if confidence in {"low", "medium", "high"} else "unknown"
                    )
            for flow in extracted:
                flow.update(scanner=scanner, snapshot_id=str(occurrence.snapshot_id))
                flows.append(flow)
        if obs.location.get("package_name"):
            chain = (
                dependency(occurrence.snapshot, obs.location)
                if can_source
                else {
                    "kind": "unknown",
                    "chain": [],
                    "manifest": None,
                    "dev_dependency": None,
                    "fixed_versions": obs.location.get("fixed_versions", []),
                    "upgrade_scope": "unknown",
                }
            )
            dependencies.append(
                {
                    "scanner": scanner,
                    **obs.location,
                    "snapshot_id": str(occurrence.snapshot_id),
                    **chain,
                }
            )
        if (
            can_source
            and dependencies
            and dependencies[-1]["scanner"] == scanner
            and dependencies[-1]["kind"] == "unknown"
        ):
            chain = sbom_chain(run, obs.location)
            if chain:
                dependencies[-1].update(chain)
        origins.append(origin_metadata(occurrence.snapshot))
        if run.id not in seen_runs:
            seen_runs.add(run.id)
            coverage.append(
                {
                    "run_id": str(run.id),
                    "run_url": "/scan-runs/" + str(run.id),
                    "kind": "static",
                    "status": run.status,
                    "coverage": run.coverage,
                    "excluded_paths": run.profile.get("excluded_paths", []) if can_source else [],
                    "not_applicable": run.profile.get("ci_not_applicable", []),
                    "not_configured": run.profile.get("ci_not_configured", []),
                    "jobs": [
                        {
                            "scanner": job.scanner,
                            "status": job.status,
                            "coverage": job.coverage,
                            "languages": job.profile.get("languages", []),
                            "rule_count": job.profile.get("rule_count"),
                            "diagnostic": job.diagnostic_code,
                            "uncovered_languages": job.profile.get("uncovered_languages", []),
                        }
                        for job in run.jobs.all()
                    ],
                }
            )
    for location in finding.codeql_locations.select_related("job__snapshot").order_by(
        "-created_at"
    )[:10]:
        scanners.add("codeql")
        cwes.update(location.cwes)
        if "codeql" not in seen_scanners:
            origins.append(origin_metadata(location.job.snapshot))
            evidence.append(
                {
                    "scanner": "codeql",
                    "version": next(
                        (
                            r.get("tool", {}).get("driver", {}).get("semanticVersion")
                            for r in (location.job.report or {}).get("runs", [])
                            if r.get("tool", {}).get("driver", {}).get("semanticVersion")
                        ),
                        None,
                    ),
                    "severity": finding.severity,
                    "rule": finding.rule_id,
                    "sast": {"policy": SAST_VERSION, "source": "recorded"},
                    "observation_id": str(location.id),
                    "snapshot_id": str(location.job.snapshot_id),
                    "run_id": None,
                    "run_url": None,
                    "observed_at": location.created_at,
                    "verification": "scanner-claimed",
                    "database_built_at": None,
                    "database_sha256": None,
                }
            )
            seen_scanners.add("codeql")
            uncovered = (
                (location.job.report or {}).get("properties", {}).get("asocUncoveredLanguages", [])
            )
            coverage.append(
                {
                    "run_id": str(location.job_id),
                    "run_url": "/projects/" + str(finding.project_id) + "/scanning",
                    "kind": "manual",
                    "status": location.job.status,
                    "coverage": "partial"
                    if uncovered
                    else "complete"
                    if location.job.status == "completed"
                    else "unknown",
                    "excluded_paths": [],
                    "not_applicable": [],
                    "not_configured": [],
                    "jobs": [
                        {
                            "scanner": "codeql",
                            "status": location.job.status,
                            "coverage": "partial"
                            if uncovered
                            else "complete"
                            if location.job.status == "completed"
                            else "unknown",
                            "languages": [
                                r.get("automationDetails", {}).get("id", "").rstrip("/")
                                for r in (location.job.report or {}).get("runs", [])
                            ],
                            "rule_count": None,
                            "diagnostic": location.job.diagnostic,
                            "uncovered_languages": uncovered,
                        }
                    ],
                }
            )
            if can_source and location.job.report:
                report = location.job.report
                # Match the exact fingerprint, including SARIF partial fingerprints and
                # indexed artifact URIs. A line can contain more than one result.
                manifest = location.job.snapshot.manifest
                if item := personal_result(report, manifest, finding.fingerprint):
                    evidence[-1]["sast"] = item["metadata"]["sast"]
                    evidence[-1]["severity"] = item["severity"]
                    for flow in codeflows(report, item["result_index"], manifest):
                        flow.update(scanner="codeql", snapshot_id=str(location.job.snapshot_id))
                        flows.append(flow)
    dynamic = list(finding.dynamic_occurrences.select_related("run").order_by("-created_at")[:10])
    for item in dynamic:
        scanners.add(item.run.scanner)
        if item.cwe:
            cwes.add(item.cwe)
        evidence.append(
            {
                "scanner": item.run.scanner,
                "version": item.run.profile.get("scanner_version"),
                "severity": finding.severity,
                "rule": item.template_id,
                "observation_id": str(item.id),
                "snapshot_id": None,
                "run_id": str(item.run_id),
                "run_url": "/projects/" + str(finding.project_id) + "/scanning",
                "observed_at": item.created_at,
                "verification": item.evidence.get("deployment_provenance", "scanner-claimed"),
                "database_built_at": None,
                "database_sha256": None,
            }
        )
        coverage.append(
            {
                "run_id": str(item.run_id),
                "run_url": "/projects/" + str(finding.project_id) + "/scanning",
                "kind": "dynamic",
                "status": item.run.status,
                "coverage": item.run.coverage,
                "excluded_paths": [],
                "not_applicable": [],
                "not_configured": [],
                "jobs": [
                    {
                        "scanner": item.run.scanner,
                        "status": item.run.status,
                        "coverage": item.run.coverage,
                        "languages": [],
                        "rule_count": None,
                        "diagnostic": item.run.diagnostic_code,
                        "uncovered_languages": [],
                    }
                ],
            }
        )
    public = knowledge(finding.rule_id, cwes, scanners, dependencies)
    from .finding_lifecycle_models import CorrelationLink

    related = []
    for link in CorrelationLink.objects.filter(
        Q(left=finding) | Q(right=finding), active=True
    ).select_related("left", "right")[:30]:
        other = link.right if link.left_id == finding.id else link.left
        if other.project_id != finding.project_id:
            continue
        tools = sorted(
            set(other.occurrence_set.values_list("observation__provenance__scanner", flat=True))
        )
        if other.codeql_locations.exists():
            tools = sorted(set(tools) | {"codeql"})
        tools = sorted(
            set(tools) | set(other.dynamic_occurrences.values_list("run__scanner", flat=True))
        )
        related.append(
            {
                "finding_id": str(other.id),
                "title": other.title,
                "severity": other.severity,
                "kind": link.kind,
                "reason": link.reason,
                "scanners": tools,
            }
        )
    origins = list({origin["snapshot_id"]: origin for origin in origins}.values())
    first_occurrence = (
        finding.occurrence_set.select_related("snapshot").order_by("created_at").first()
    )
    first_codeql = (
        finding.codeql_locations.select_related("job__snapshot").order_by("created_at").first()
    )
    first_sources = []
    if first_occurrence:
        first_sources.append((first_occurrence.created_at, first_occurrence.snapshot))
    if first_codeql:
        first_sources.append((first_codeql.created_at, first_codeql.job.snapshot))
    if first_sources:
        first_snapshot = min(first_sources, key=lambda row: row[0])[1]
        existing = next(
            (origin for origin in origins if origin["snapshot_id"] == str(first_snapshot.id)), None
        )
        if existing:
            existing["observed_as"] = "first"
        else:
            origins.insert(0, {**origin_metadata(first_snapshot), "observed_as": "first"})
    source_evidence = [item for item in evidence if item["snapshot_id"]]
    if source_evidence:
        latest_id = max(source_evidence, key=lambda item: item["observed_at"])["snapshot_id"]
        for origin in origins:
            if origin["snapshot_id"] == latest_id:
                origin["observed_as"] = (
                    "first_and_latest" if origin["observed_as"] == "first" else "latest"
                )
    dates = [finding.created_at, *[item["observed_at"] for item in evidence]]
    return {
        "guidance": guidance(public),
        "knowledge": public,
        "cwes": sorted(cwes),
        "scanners": sorted(scanners),
        "priority": priority(finding, assessment, active_policy["data"]),
        "project_id": str(finding.project_id),
        "triage_policy": active_policy,
        "assessment": assessment,
        "dataflows": flows[:12],
        "dependencies": dependencies,
        "evidence": evidence,
        "coverage": coverage,
        "origins": origins,
        "first_seen": min(dates),
        "last_seen": max(dates),
        "suggested_due_at": finding.created_at + timedelta(days=sla_days)
        if sla_days is not None
        else None,
        "suggested_sla_days": sla_days,
        "source_access": can_source,
        "related_evidence": related,
    }


class Enrichment(APIView):
    def get(self, request, id):
        finding = (
            Finding.objects.select_related("project")
            .filter(id=id, project__in=accessible_projects(request.user))
            .first()
        )
        if finding is None:
            raise Http404
        requested = request.query_params.get("evidence_run_id")
        run_id = serializers.UUIDField().run_validation(requested) if requested else None
        return Response(enrich(finding, request.user, evidence_run_id=run_id))


class Source(APIView):
    def get(self, request, id):
        from uuid import UUID

        from .authorization import authorize
        from .finding_source import context
        from .models import SourceSnapshot

        finding = Finding.objects.filter(
            id=id, project__in=accessible_projects(request.user)
        ).first()
        if finding is None:
            raise Http404
        authorize(request.user, finding.project_id, "source:read")
        snapshot_id = request.query_params.get("snapshot_id")
        try:
            snapshot_id = UUID(snapshot_id)
            snapshot = SourceSnapshot.objects.filter(
                id=snapshot_id, project=finding.project
            ).first()
            line = int(request.query_params.get("line", "1"))
        except (ValueError, TypeError, serializers.ValidationError):
            raise serializers.ValidationError("Некорректные координаты исходника.") from None
        if snapshot is None or not (
            finding.occurrence_set.filter(snapshot=snapshot).exists()
            or finding.codeql_locations.filter(job__snapshot=snapshot).exists()
        ):
            raise Http404
        path = request.query_params.get("path", "")
        if not any(row["path"] == path for row in snapshot.manifest) or line < 1:
            raise serializers.ValidationError("Файл или строка отсутствует в снимке.")
        source = context(snapshot, path, line, line)
        if source is None:
            raise serializers.ValidationError("Контекст исходника недоступен.")
        return Response(
            {"path": path, "snapshot_id": str(snapshot.id), "line": line, "source_context": source}
        )
