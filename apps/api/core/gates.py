"""Reproducible static gates. Mutable triage status never grants an exemption."""

import hashlib
import json
import re
from datetime import timedelta

from django.db import transaction
from django.http import Http404
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from rest_framework import serializers
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import accessible_projects, authorize, has_permission
from .models import AuditEvent, CICheck, GateEvaluation, Occurrence, PolicyVersion, Project, ScanRun
from .project_views import StrictInput

BASELINE = {
    "version": "static-zip-v1",
    "required_scanners": ["semgrep", "gitleaks", "syft", "grype"],
    "blocking_severities": ["high", "critical"],
    "block_secrets": True,
    "max_age_seconds": 86400,
    "database_max_age_seconds": 259200,
    "triage_exemptions": False,
    "scope": "all-observations-in-run",
    "evaluator_version": "zip-gate-v1",
}
GITLAB_POLICY = {**BASELINE, "version": "static-gitlab-v1", "evaluator_version": "gitlab-gate-v1"}
GITLAB_CI_POLICY = {
    **GITLAB_POLICY,
    "version": "static-gitlab-ci-v1",
    "evaluator_version": "gitlab-ci-gate-v1",
}
GITLAB_OIDC_POLICY = {
    **GITLAB_CI_POLICY,
    "version": "static-gitlab-oidc-v1",
    "evaluator_version": "gitlab-oidc-gate-v1",
}
# Preserve pinned documents for historical replay.
LEGACY_POLICIES = {
    p["version"]: p for p in (BASELINE, GITLAB_POLICY, GITLAB_CI_POLICY, GITLAB_OIDC_POLICY)
}
BASELINE = {
    **BASELINE,
    "version": "static-zip-v2",
    "evaluator_version": "zip-gate-v2",
    "waiver_mode": "finding-source-v1",
}
GITLAB_POLICY = {**BASELINE, "version": "static-gitlab-v2", "evaluator_version": "gitlab-gate-v2"}
GITLAB_CI_POLICY = {
    **GITLAB_POLICY,
    "version": "static-gitlab-ci-v2",
    "evaluator_version": "gitlab-ci-gate-v2",
}
GITLAB_OIDC_POLICY = {
    **GITLAB_CI_POLICY,
    "version": "static-gitlab-oidc-v2",
    "evaluator_version": "gitlab-oidc-gate-v2",
}

TERMINAL = {"completed", "partial", "failed", "cancelled", "timed_out"}
INVENTORY_POLICY = {
    **BASELINE,
    "version": "external-inventory-v1",
    "evaluator_version": "external-inventory-v1",
    "required_scanners": ["sbom-import", "grype"],
    "scope": "imported-inventory-only",
}
# Inventory checks deliberately retain their original scope and policy digest.
LEGACY_POLICIES.update(
    {p["version"]: p for p in (BASELINE, GITLAB_POLICY, GITLAB_CI_POLICY, GITLAB_OIDC_POLICY)}
)


def _v3(previous):
    return {
        **previous,
        "version": previous["version"].removesuffix("-v2") + "-v3",
        "evaluator_version": previous["evaluator_version"].removesuffix("-v2") + "-v3",
        "code_security": "code-security-v1",
    }


BASELINE = _v3(BASELINE)
GITLAB_POLICY = _v3(GITLAB_POLICY)
GITLAB_CI_POLICY = _v3(GITLAB_CI_POLICY)
GITLAB_OIDC_POLICY = _v3(GITLAB_OIDC_POLICY)
OIDC_VERSIONS = {f"static-gitlab-oidc-v{v}" for v in (1, 2, 3)}
CI_VERSIONS = OIDC_VERSIONS | {f"static-gitlab-ci-v{v}" for v in (1, 2, 3)}
GITLAB_VERSIONS = CI_VERSIONS | {f"static-gitlab-v{v}" for v in (1, 2, 3)}
SEVERITIES = {"info", "low", "medium", "high", "critical"}


def digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def reason(code, scanner=None, finding_id=None, observation_id=None):
    return dict(code=code, scanner=scanner, finding_id=finding_id, observation_id=observation_id)


def codeql_plan(profile):
    """Freeze the admission decision. Replay must not consult current project settings."""
    plan = profile.get("static_plan", [])
    if not isinstance(plan, list):
        return "conflict"
    statuses = set()
    for row in plan:
        if not isinstance(row, dict):
            return "conflict"
        if row.get("scanner") == "codeql":
            if row.get("status") not in (
                "scheduled", "not_configured", "not_applicable", "private_only"
            ):
                return "conflict"
            statuses.add(row["status"])
    for field, status in (
        ("ci_required_scanners", "scheduled"),
        ("ci_not_applicable", "not_applicable"),
        ("ci_not_configured", "not_configured"),
    ):
        if "codeql" in profile.get(field, []):
            statuses.add(status)
    if not statuses:
        return "unspecified"
    return statuses.pop() if len(statuses) == 1 else "conflict"


def verdict(inputs, policy):
    """Only captured JSON inputs; evaluation time is an explicit input."""
    reasons, blockers = [], []
    if (
        inputs.get("analysis_scope", "full") != "full"
        or inputs.get("preliminary") is True
        or inputs.get("source", {}).get("merge_request")
    ):
        reasons.append(reason("preliminary_scope"))
    if policy["version"] in GITLAB_VERSIONS:
        source = inputs.get("source", {})
        if (
            source.get("kind") != "gitlab"
            or any(
                not isinstance(source.get(key), str)
                or not re.fullmatch(r"[a-f0-9]{40}", source[key])
                for key in ("commit_sha", "tree_sha")
            )
            or type(source.get("remote_project_id")) is not int
            or source.get("remote_project_id", 0) < 1
            or any(
                not isinstance(source.get(key), str) or not source[key]
                for key in ("instance_url", "repository_path", "ref", "web_url")
            )
        ):
            reasons.append(reason("source_identity_missing"))
    if policy["version"] in CI_VERSIONS:
        context = inputs.get("ci_context", {})
        source = inputs.get("source", {})
        if (
            any(
                context.get(key) != source.get(key)
                for key in ("instance_url", "remote_project_id", "ref", "commit_sha")
            )
            or context.get("source")
            not in (
                {"push", "merge_request_event"}
                if policy["version"] in OIDC_VERSIONS
                else {"push"}
            )
            or type(context.get("pipeline_id")) is not int
            or context.get("pipeline_id", 0) < 1
        ):
            reasons.append(reason("ci_context_mismatch"))
    if inputs.get("security_holds"):
        blockers.append(reason("security_hold"))
    now = parse_datetime(inputs["evaluated_at"])
    if policy["version"] in OIDC_VERSIONS:
        identity = inputs.get("ci_identity", {})
        context = inputs.get("ci_context", {})
        if (
            any(
                type(identity.get(key)) is not int or identity.get(key, 0) < 1
                for key in ("job_id", "runner_id", "trust_revision")
            )
            or identity.get("issuer") != context.get("instance_url")
            or not isinstance(identity.get("audience"), str)
            or not re.fullmatch(r"urn:appsec:ci:[a-f0-9-]{36}", identity.get("audience", ""))
            or not isinstance(identity.get("jti_sha256"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", identity.get("jti_sha256", ""))
            or type(identity.get("expires_at")) is not int
            or identity.get("expires_at", 0) <= now.timestamp()
            or (
                context.get("source") == "merge_request_event"
                and (
                    type(context.get("mr_iid")) is not int
                    or context.get("mr_iid", 0) < 1
                    or not context.get("target_ref")
                )
            )
        ):
            reasons.append(reason("ci_identity_invalid"))
    expires = None
    finished = parse_datetime(inputs["finished_at"]) if inputs["finished_at"] else None
    if finished:
        expires = finished + timedelta(seconds=policy["max_age_seconds"])
    jobs = {job["scanner"]: job for job in inputs["jobs"]}
    required = list(policy["required_scanners"])
    if "trivy" in jobs and "trivy" not in required:
        required.append("trivy")
    required.extend(s for s in inputs.get("ci_required_scanners", []) if s not in required)
    code_security = policy.get("code_security") == "code-security-v1"
    if code_security:
        if (
            "semgrep_rules" in inputs
            or inputs.get("excluded_paths")
            or jobs.get("semgrep", {}).get("limited_scope")
        ):
            reasons.append(reason("restricted_semgrep", "semgrep"))
        plan = inputs.get("codeql_plan", "unspecified")
        expected = (
            "codeql" in required
            or plan == "scheduled"
            or "codeql" in jobs
            or any(item["scanner"] == "codeql" for item in inputs["observations"])
        )
        if plan == "conflict" or (expected and plan not in {"scheduled", "unspecified"}):
            reasons.append(reason("codeql_plan_mismatch", "codeql"))
        if expected and "codeql" not in required:
            required.append("codeql")
    for scanner in required:
        job = jobs.get(scanner)
        if job is None:
            reasons.append(reason("missing_scanner", scanner))
        elif (
            job["status"] != "succeeded"
            or job["coverage"] != "complete"
            or (code_security and scanner == "codeql" and job.get("uncovered_languages"))
        ):
            reasons.append(reason("incomplete_scanner", scanner))
        if scanner in {"grype", "trivy", "osv"} and job is not None:
            built = parse_datetime((job.get("database_verified_at") if scanner == "osv" else None) or job.get("database_built_at") or "")
            if built is None or timezone.is_naive(built) or built > now:
                reasons.append(reason("database_provenance_missing", scanner))
            else:
                deadline = built + timedelta(seconds=policy["database_max_age_seconds"])
                expires = min(expires, deadline) if expires else deadline
    from .waivers import applicable

    accepted = []
    for item in inputs["observations"]:
        if item["severity"] not in SEVERITIES:
            reasons.append(
                reason("unknown_severity", item["scanner"], item["finding_id"], item["id"])
            )
        if (policy["block_secrets"] and item["scanner"] == "gitleaks") or item[
            "severity"
        ] in policy["blocking_severities"]:
            waiver = applicable(item, inputs, policy)
            if waiver is not None and item["scanner"] != "gitleaks":
                deadline = parse_datetime(waiver["expires_at"])
                expires = min(expires, deadline) if expires else deadline
                accepted.append(
                    {
                        **reason("risk_accepted", item["scanner"], item["finding_id"], item["id"]),
                        "waiver_id": waiver["id"],
                    }
                )
                continue
            blockers.append(
                reason(
                    "secret_detected" if item["scanner"] == "gitleaks" else "blocking_severity",
                    item["scanner"],
                    item["finding_id"],
                    item["id"],
                )
            )
    external_pending = False
    outcomes = []
    if "sonar_ci" in inputs:
        from .sonar_ci import decision

        status, code = decision(inputs["sonar_ci"])
        outcomes.append(("sonar", status, code))
    if inputs.get("ci_environments"):
        from .ci_environment import decision as environment_decision

        for evidence in inputs["ci_environments"]:
            status, code, deadline = environment_decision(evidence)
            outcomes.append(("dast", status, code))
            if deadline:
                expires = min(expires, deadline) if expires else deadline
    for scanner, status, code in outcomes:
        if status == "pending":
            external_pending = True
        elif status == "fail":
            blockers.append(reason(code, scanner))
        elif status != "pass":
            reasons.append(reason(code, scanner))
    if inputs["run_status"] not in TERMINAL or external_pending:
        status = "pending"
        reasons.insert(0, reason("analysis_pending"))
    elif expires and now >= expires:
        status = "expired"
        reasons.insert(0, reason("analysis_expired"))
    else:
        if inputs["run_status"] != "completed" or inputs["coverage"] != "complete" or not finished:
            reasons.insert(0, reason("incomplete_run"))
        status = "error" if reasons else "fail" if blockers else "pass"
    return status, reasons + blockers + accepted, expires


def capture(run, evaluated_at, policy=BASELINE):
    code_security = policy.get("code_security") == "code-security-v1"
    jobs = []
    for job in run.jobs.order_by("scanner"):
        scope = {}
        if code_security and job.scanner == "semgrep":
            scope["limited_scope"] = "semgrep_rules" in job.profile or bool(
                job.profile.get("excluded_paths")
            )
        if code_security and job.scanner == "codeql":
            scope["uncovered_languages"] = bool(job.profile.get("uncovered_languages"))
        jobs.append(
            {
                **scope,
                "id": str(job.id),
                "scanner": job.scanner,
                "status": job.status,
                "coverage": job.coverage,
                "required": job.required,
                "profile_sha256": digest(job.profile),
                "database_built_at": job.profile.get("database_built_at"),
                "database_verified_at": job.profile.get("database_verified_at"),
                "database_sha256": job.profile.get("database_sha256"),
            }
        )
    observations = []
    rows = (
        Occurrence.objects.filter(observation__attempt__job__run=run)
        .select_related("observation__attempt__job", "observation__artifact", "finding")
        .order_by("observation_id")
    )
    for row in rows:
        obs = row.observation
        observations.append(
            {
                "id": str(obs.id),
                "finding_id": str(row.finding_id),
                "scanner": obs.attempt.job.scanner,
                "severity": obs.severity,
                "artifact_id": str(obs.artifact_id),
                "artifact_sha256": obs.artifact.sha256,
                "provenance_sha256": digest(obs.provenance),
                "triage_revision": row.finding.triage_revision,
                "triage_status": row.finding.status,
                "triage_disposition": row.finding.disposition,
            }
        )
    return {
        "analysis_scope": run.profile.get("analysis_scope", "full"),
        **({"codeql_plan": codeql_plan(run.profile)} if code_security else {}),
        "preliminary": run.profile.get("preliminary", False),
        "selected_scanners": run.profile.get("selected_scanners"),
        **{k: run.profile[k] for k in ("ci_required_scanners", "ci_not_applicable") if k in run.profile},
        **({"semgrep_rules": run.profile["semgrep_rules"]} if "semgrep_rules" in run.profile else {}),
        "excluded_paths": run.profile.get("excluded_paths", []),
        "security_revision": run.project.security_revision,
        "run_id": str(run.id),
        "snapshot_id": str(run.snapshot_id),
        "archive_sha256": run.snapshot.archive_sha256,
        "source": run.snapshot.origin or {"kind": "zip"},
        "run_status": run.status,
        "coverage": run.coverage,
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
        "evaluated_at": evaluated_at.isoformat(),
        "jobs": jobs,
        "observations": observations,
    }


def pinned_policy(document):
    policy, _ = PolicyVersion.objects.get_or_create(
        version=document["version"], defaults={"document": document, "sha256": digest(document)}
    )
    if policy.sha256 != digest(document) or policy.document != document:
        raise serializers.ValidationError("Stored baseline policy does not match its version")
    return policy


@transaction.atomic
def evaluate(actor, run_id):
    run = ScanRun.objects.filter(id=run_id, project__in=accessible_projects(actor)).first()
    if run is None:
        raise Http404
    authorize(actor, run.project_id, "gate:evaluate")
    # Project -> run agrees with authenticated runner callback admission/revocation.
    Project.objects.select_for_update(no_key=True).get(id=run.project_id)
    run = ScanRun.objects.select_for_update().select_related("snapshot").get(id=run.id)
    authorize(actor, run.project_id, "gate:evaluate")
    document = GITLAB_POLICY if run.snapshot.origin.get("kind") == "gitlab" else BASELINE
    if run.snapshot.origin.get("kind") in {"sbom", "registry-image"}:
        document = INVENTORY_POLICY
    check = CICheck.objects.select_related("policy").filter(source_import__run=run).first()
    policy = check.policy if check else pinned_policy(document)
    if policy.sha256 != digest(policy.document):
        raise serializers.ValidationError("Stored policy digest does not match")
    now = timezone.now()
    inputs = capture(run, now, policy.document)
    if check:
        from . import ci_environment, sonar_ci

        external = sonar_ci.capture(run)
        if external is not None:
            inputs["sonar_ci"] = external
        environments = ci_environment.capture(run, now)
        if environments:
            inputs["ci_environments"] = environments
        inputs["ci_context"] = check.context
        if check.trust_id:
            inputs["ci_identity"] = check.identity
    from .holds import snapshot

    inputs["security_holds"] = snapshot(run.project_id, inputs.get("ci_context", {}).get("mr_iid"))
    from .waivers import capture as capture_waivers

    waiver_source = inputs["source"]
    if inputs.get("ci_context", {}).get("ref_type") == "tag":
        waiver_source = {**waiver_source, "ref_type": "tag"}
    inputs["risk_waivers"] = capture_waivers(
        run.project_id, waiver_source, inputs["archive_sha256"], inputs["observations"], now
    )
    status, reasons, expires = verdict(inputs, policy.document)
    result = GateEvaluation.objects.create(
        run=run,
        policy=policy,
        actor=actor,
        evaluated_at=now,
        expires_at=expires,
        status=status,
        inputs=inputs,
        input_sha256=digest(inputs),
        reasons=reasons,
    )
    AuditEvent.objects.create(
        project=run.project, actor=actor, action="gate.evaluated", resource_id=result.id
    )
    return result


def metadata(result):
    policy = result.policy
    status = result.status
    if result.expires_at and timezone.now() >= result.expires_at and status != "pending":
        status = "expired"
    from .holds import snapshot

    current_holds = snapshot(
        result.run.project_id, result.inputs.get("ci_context", {}).get("mr_iid")
    )
    revision = Project.objects.get(id=result.run.project_id).security_revision
    invalidation = "expired" if status == "expired" else None
    if result.status == "pass" and current_holds:
        status, invalidation = "fail", "security_hold"
    elif result.status == "pass" and revision != result.inputs.get("security_revision", 0):
        status, invalidation = "expired", "security_context_changed"
    from .waivers import live_validity

    if result.status == "pass" and not live_validity(result.inputs):
        status, invalidation = "expired", "waiver_changed"
    if status == "pass" and result.inputs.get("ci_context"):
        from .ci import gate_plan_current

        if not gate_plan_current(result):
            status, invalidation = "expired", "scanner_profile_changed"
    return {
        "active_holds": current_holds,
        "invalidation_reason": invalidation,
        "id": result.id,
        "run_id": result.run_id,
        "snapshot_id": result.inputs["snapshot_id"],
        "source": result.inputs.get("source", {"kind": "zip"}),
        "archive_sha256": result.inputs["archive_sha256"],
        "policy": {**policy.document, "sha256": policy.sha256},
        "evaluated_at": result.evaluated_at,
        "expires_at": result.expires_at,
        "status": status,
        "evaluated_status": result.status,
        "input_sha256": result.input_sha256,
        "inputs": result.inputs,
        "reasons": result.reasons,
    }


class EvaluateInput(StrictInput):
    run_id = serializers.UUIDField()


class Evaluate(APIView):
    def post(self, request):
        payload = EvaluateInput(data=request.data)
        payload.is_valid(raise_exception=True)
        return Response(
            metadata(evaluate(request.user, payload.validated_data["run_id"])), status=201
        )


class RunGate(APIView):
    def get(self, request, id):
        run = ScanRun.objects.filter(id=id, project__in=accessible_projects(request.user)).first()
        if run is None:
            raise Http404
        authorize(request.user, run.project_id, "gate:read")
        latest = (
            run.gate_evaluations.select_related("policy").order_by("-evaluated_at", "-id").first()
        )
        return Response(
            {
                "latest": metadata(latest) if latest else None,
                "can_evaluate": has_permission(request.user, run.project, "gate:evaluate"),
            }
        )


class Detail(APIView):
    def get(self, request, id):
        result = (
            GateEvaluation.objects.select_related("policy", "run")
            .filter(id=id, run__project__in=accessible_projects(request.user))
            .first()
        )
        if result is None:
            raise Http404
        authorize(request.user, result.run.project_id, "gate:read")
        return Response(metadata(result))
