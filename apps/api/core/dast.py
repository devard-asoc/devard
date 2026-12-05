"""Approved isolated-network DAST. No arbitrary URL probing from the web process."""

import json
import os
import re
import ssl
import stat
from datetime import timedelta
from urllib.parse import urlsplit

from django.conf import settings
from django.core import signing
from django.db import transaction
from django.http import Http404
from django.utils import timezone
from rest_framework import serializers
from rest_framework.exceptions import AuthenticationFailed, PermissionDenied
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from services.dast.openapi_scope import METHODS, classify, scenario_paths
from services.dast.operations import compile_operations, excluded_path

from . import runner_pools
from .authorization import authorize, has_permission
from .dast_models import DastOccurrence, DastRun, DastTarget
from .gates import digest
from .models import AuditEvent, Finding, Project, RepositoryConnection, SourceSnapshot
from .openapi_yaml import parse_openapi_yaml
from .postman import convert as convert_postman
from .project_views import StrictInput
from .runner_identities import authenticate, usable
from .runner_models import RunnerIdentity
from .services import Conflict

SCANNERS = {"nuclei", "zap", "nikto"}


def config():
    path = settings.DAST_CONFIG_PATH
    if not path.exists():
        return {"networks": {}}
    try:
        info = path.stat()
        if (
            info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) & 0o077
            or info.st_size > 1024 * 1024
        ):
            raise ValueError()
        data = json.loads(path.read_text())
        if not isinstance(data.get("networks"), dict):
            raise ValueError()
        return data
    except (OSError, ValueError, TypeError):
        raise serializers.ValidationError("DAST operator configuration unavailable") from None


def binding(target, *, require_verified=True):
    from .environment_models import Environment
    from .environments import runtime_binding

    env = (
        Environment.objects.select_related(
            "target", "runner__created_by", "runner__project", "template"
        )
        .filter(target=target)
        .first()
    )
    if env is not None:
        return runtime_binding(env, require_verified=require_verified)
    try:
        value = config()["networks"][target.network_ref]
        parsed = urlsplit(target.origin)
        if (
            str(value["project_id"]) != str(target.project_id)
            or value["origin"] != target.origin
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.path not in {"", "/"}
            or parsed.scheme not in {"http", "https"}
            or not value["network"].startswith("appsec-dast-")
            or value.get("isolation") != "internal-single-target"
            or not value.get("target_container")
        ):
            raise ValueError()
        if parsed.scheme == "https":
            ca = value.get("tls_ca_pem")
            if (
                target.origin != "https://appsec-target:8443"
                or not isinstance(ca, str)
                or not 1 <= len(ca) <= 16384
                or "PRIVATE KEY" in ca
            ):
                raise ValueError()
            try:
                ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=ca)
            except (ValueError, ssl.SSLError):
                raise ValueError() from None
        if target.auth_ref and target.auth_ref not in value.get("auth", {}):
            raise ValueError()
        auth = value.get("auth", {}).get(target.auth_ref, {})
        if (
            auth.get("type") in {"form", "oidc"} or "x-asoc-auth-workflow" in target.openapi
        ) and parsed.scheme != "https":
            raise ValueError()
        if "deployment" in value:
            dep = value["deployment"]
            if (
                not isinstance(dep, dict)
                or set(dep) != {"repository", "commit_sha", "image_id"}
                or not isinstance(dep["repository"], str)
                or not re.fullmatch(r"[a-f0-9]{40}", dep["commit_sha"])
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", dep["image_id"])
            ):
                raise ValueError()
            repo = RepositoryConnection.objects.filter(
                project_id=target.project_id, web_url=dep["repository"]
            ).first()
            if (
                not repo
                or not SourceSnapshot.objects.filter(
                    project_id=target.project_id,
                    origin__kind="gitlab",
                    origin__remote_project_id=repo.remote_project_id,
                    origin__web_url=repo.web_url,
                    origin__commit_sha=dep["commit_sha"],
                ).exists()
            ):
                raise ValueError()
        return value
    except (ValueError, KeyError, TypeError):
        raise serializers.ValidationError(
            "Target has no approved isolated network binding"
        ) from None


def uses_auth(target):
    return bool(target.auth_ref or "x-asoc-auth-workflow" in target.openapi)


def auth_workflow_profile(target, b):
    """Resolve credential fields only for the registered runner, never public DTOs."""
    recipe = target.openapi.get("x-asoc-auth-workflow")
    if recipe is None:
        return None
    from services.dast.auth_workflow import validate_auth_recipe

    try:
        recipe = validate_auth_recipe(recipe)
        if not target.origin.startswith("https://"):
            raise ValueError("API authentication requires HTTPS")
        source = b.get("auth", {}).get(target.auth_ref, {})
        secret_variables = {}
        for name, field in recipe.get("secrets", {}).items():
            if field not in {"value", "username"}:
                raise ValueError("Invalid credential field")
            value = source.get(field)
            if not isinstance(value, str) or not 1 <= len(value) <= 4096 or "\x00" in value:
                raise ValueError("Selected credential profile does not provide the required field")
            secret_variables[name] = value
        return {
            "type": "workflow",
            "recipe": recipe,
            "secret_variables": secret_variables,
            "verify_path": recipe["verify"]["path"],
            "identity_field": recipe["verify"]["identity_field"],
            "expected": recipe["verify"]["expected"],
        }
    except (ValueError, KeyError, TypeError, RecursionError):
        raise serializers.ValidationError(
            "Invalid API authentication recipe or unavailable credential reference"
        ) from None


def runner_auth(target, b):
    if "x-asoc-auth-workflow" in target.openapi:
        return auth_workflow_profile(target, b)
    profile = b.get("auth", {}).get(target.auth_ref)
    if not profile or profile.get("type") != "oidc":
        return profile
    from services.dast.oidc_session import profile_id, session_path

    path = session_path(settings.DAST_CONFIG_PATH, target.network_ref, target.auth_ref)
    try:
        info = path.stat()
        if info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 8192:
            raise ValueError()
        session = json.loads(path.read_text())
        if (
            session["binding"] != profile_id(b, profile)
            or session["expires_at"] <= timezone.now().timestamp()
            or not isinstance(session["value"], str)
            or not 1 <= len(session["value"]) <= 4096
        ):
            raise ValueError()
        from .environment_models import Environment
        from .environments import configuration_digest

        env = (
            Environment.objects.select_related("target", "runner", "template")
            .filter(target=target)
            .first()
        )
        if env is not None and (
            session.get("target_revision") != target.revision
            or session.get("environment_configuration_sha256") != configuration_digest(env)
        ):
            raise ValueError()
        return {
            **profile,
            "type": "bearer",
            "value": session["value"],
            "expires_at": session["expires_at"],
        }
    except (OSError, TypeError, ValueError, KeyError):
        raise serializers.ValidationError("Renew the target OIDC session") from None


def ready(target):
    from .environments import is_ready

    environment_ready = is_ready(target)
    if environment_ready is not None:
        return environment_ready
    return (
        target.enabled
        and target.approved_by_id is not None
        and has_permission(target.approved_by, target.project, "target:approve")
    )


def target_data(t):
    from collections import Counter

    from .environment_models import Environment
    from .environments import effective_state

    env = (
        Environment.objects.select_related(
            "target", "runner__created_by", "runner__project", "template"
        )
        .filter(target=t)
        .first()
    )
    b = binding(t, require_verified=False)
    operations, skipped = compile_operations(t.openapi)
    scope = classify(t.openapi)
    return {
        **(
            {
                "environment_id": str(t.id),
                "environment_state": effective_state(env),
            }
            if env
            else {}
        ),
        "scan_options": env.configuration.get("scan_options", {}) if env else {},
        "available_scanners": list(b.get("scanners", {})),
        "id": t.id,
        "name": t.name,
        "origin": t.origin,
        "network_ref": t.network_ref,
        "auth_ref": t.auth_ref,
        "auth_method": "api_workflow"
        if "x-asoc-auth-workflow" in t.openapi
        else b.get("auth", {}).get(t.auth_ref, {}).get("type", "none"),
        "auth_workflow_steps": len(t.openapi.get("x-asoc-auth-workflow", {}).get("steps", [])),
        "max_rps": t.max_rps,
        "revision": t.revision,
        "approved": ready(t),
        "approved_by": t.approved_by.username if t.approved_by_id else None,
        "approved_at": t.approved_at,
        "approval_reason": t.approval_reason,
        "openapi_paths": len(t.openapi.get("paths", {})),
        "eligible_gets": scope.eligible_gets,
        "scenario_steps": len(scenario_paths(t.openapi)),
        "workflow_steps": len(operations),
        "workflow_preview": [
            {
                "name": op.get("workflow", {}).get("name", ""),
                "method": op["method"],
                "path": op["path"],
                "extracts": list(op.get("workflow", {}).get("extract", {})),
                "assertions": len(op.get("workflow", {}).get("assertions", [])),
            }
            for op in operations
        ],
        "workflow_skipped": dict(Counter(item["reason"] for item in skipped)),
        "allowed_modes": binding(t, require_verified=False).get("allowed_modes", []),
        "nuclei_template_groups": binding(t, require_verified=False)
        .get("scanners", {})
        .get("nuclei", {})
        .get("active", {})
        .get("template_groups", []),
        "skipped_operations": scope.skipped,
        "deployment_provenance": "unknown",
    }


def run_data(r):
    return {
        "id": r.id,
        "batch_id": str(r.batch_id) if r.batch_id else None,
        "batch_position": r.batch_position,
        "target_id": r.target_id,
        "target_revision": r.target_revision,
        "scanner": r.scanner,
        "mode": r.profile.get("mode", "baseline"),
        "status": r.status,
        "coverage": r.coverage,
        "diagnostic_code": r.diagnostic_code,
        "created_at": r.created_at,
        "finished_at": r.finished_at,
        "findings": r.dastoccurrence_set.count(),
        "report_sha256": r.report_sha256 or None,
        "deployment_provenance": "external_deployment_observed"
        if r.health.get("deployment_attestation")
        else ("image_revision_observed" if r.health.get("deployment") else "unknown"),
        "health": r.health,
    }


def validate_openapi(spec, origin):
    if spec == {}:
        return {}
    if (
        not isinstance(spec, dict)
        or len(json.dumps(spec)) > 1024 * 1024
        or not re.fullmatch(r"3\.\d+\.\d+", str(spec.get("openapi", "")))
        or not isinstance(spec.get("paths"), dict)
        or len(spec["paths"]) > 500
    ):
        raise serializers.ValidationError("Only bounded OpenAPI 3 JSON is supported")

    def walk(v, depth=0):
        if depth > 30:
            raise serializers.ValidationError("OpenAPI nesting limit")
        if isinstance(v, dict):
            if "$ref" in v and (not isinstance(v["$ref"], str) or not v["$ref"].startswith("#/")):
                raise serializers.ValidationError("External OpenAPI references are forbidden")
            for k, item in v.items():
                if k in {"callbacks", "webhooks", "links"} and item:
                    raise serializers.ValidationError(
                        "Callbacks, links and webhooks are outside this profile"
                    )
                walk(item, depth + 1)
        elif isinstance(v, list):
            for item in v:
                walk(item, depth + 1)

    walk(spec)

    def validate_servers(obj):
        if not isinstance(obj, dict):
            raise serializers.ValidationError("Invalid OpenAPI path or operation")
        servers = obj.get("servers", [])
        if not isinstance(servers, list) or any(
            not isinstance(server, dict)
            or not isinstance(server.get("url"), str)
            or server["url"].rstrip("/") != origin.rstrip("/")
            for server in servers
        ):
            raise serializers.ValidationError("OpenAPI server must match approved target origin")

    validate_servers(spec)
    for item in spec["paths"].values():
        validate_servers(item)
        for method in METHODS.intersection(item):
            validate_servers(item[method])
    for path in spec["paths"]:
        if (
            not isinstance(path, str)
            or not path.startswith("/")
            or any(c in path for c in ["..", "\\", "?", "#", "\x00"])
        ):
            raise serializers.ValidationError("Invalid API path")
    sequence = spec.get("x-asoc-get-sequence")
    if "x-asoc-get-sequence" in spec and (
        not isinstance(sequence, list)
        or len(sequence) > 100
        or any(not isinstance(path, str) or path not in spec["paths"] for path in sequence)
    ):
        raise serializers.ValidationError("Invalid ordered GET sequence")
    exclusions = spec.get("x-asoc-excluded-paths", [])
    sequence = spec.get("x-asoc-operation-sequence", [])
    if (
        not isinstance(exclusions, list)
        or len(exclusions) > 100
        or any(not isinstance(path, str) or path not in spec["paths"] for path in exclusions)
        or not isinstance(sequence, list)
        or len(sequence) > 100
        or any(
            not isinstance(step, dict)
            or set(step) - {"method", "path", "request"}
            or not isinstance(step.get("method"), str)
            or step["method"].lower() not in METHODS
            or not isinstance(step.get("path"), str)
            or step["path"] not in spec["paths"]
            for step in sequence
        )
    ):
        raise serializers.ValidationError("Invalid operation sequence or exclusions")
    if "x-asoc-workflow" in spec:
        from services.dast.workflow import compile_workflow

        try:
            compile_workflow(spec)
        except (ValueError, TypeError, KeyError, RecursionError) as error:
            raise serializers.ValidationError(str(error)) from None
    if "x-asoc-auth-workflow" in spec:
        from services.dast.auth_workflow import validate_auth_recipe

        try:
            validate_auth_recipe(spec["x-asoc-auth-workflow"])
            if not origin.startswith("https://"):
                raise ValueError("API authentication requires HTTPS")
        except (ValueError, KeyError, TypeError, RecursionError):
            raise serializers.ValidationError(
                "Invalid API authentication recipe; HTTPS is required"
            ) from None
    if "path_limit" in classify(spec).skipped:
        raise serializers.ValidationError("Baseline supports at most 100 distinct paths")
    return spec


class TargetInput(StrictInput):
    name = serializers.CharField(max_length=200)
    network_ref = serializers.CharField(max_length=100)
    auth_ref = serializers.CharField(max_length=100, required=False, default="", allow_blank=True)
    max_rps = serializers.IntegerField(min_value=1, max_value=25, default=5)
    postman = serializers.JSONField(required=False)
    environment = serializers.JSONField(required=False)
    openapi = serializers.JSONField(required=False)
    openapi_yaml = serializers.CharField(
        required=False, trim_whitespace=False, max_length=512 * 1024
    )

    def validate(self, data):
        if "postman" in data and ("openapi" in data or "openapi_yaml" in data):
            raise serializers.ValidationError("Supply one API specification")
        if "environment" in data and "postman" not in data:
            raise serializers.ValidationError("Environment requires a Postman collection")
        if "openapi_yaml" in data:
            if "openapi" in data:
                raise serializers.ValidationError("Supply one OpenAPI document")
            data["openapi"] = parse_openapi_yaml(data.pop("openapi_yaml"))
        return data


class Targets(APIView):
    def get(self, request, id):
        p = authorize(request.user, id)
        manage = has_permission(request.user, p, "target:edit")
        choices = (
            [
                {
                    "network_ref": key,
                    "origin": v["origin"],
                    "auth_refs": list(v.get("auth", {})),
                    "auth_methods": {
                        ref: auth.get("type", "") for ref, auth in v.get("auth", {}).items()
                    },
                    "scanners": list(v.get("scanners", {})),
                    "allowed_modes": v.get("allowed_modes", []),
                }
                for key, v in config()["networks"].items()
                if str(v.get("project_id")) == str(id)
            ]
            if manage
            else []
        )
        return Response(
            {
                "results": [
                    target_data(t)
                    for t in DastTarget.objects.filter(project=p).select_related(
                        "approved_by", "project"
                    )
                ],
                "bindings": choices,
                "can_manage": manage,
                "can_approve": has_permission(request.user, p, "target:approve"),
                "can_run": has_permission(request.user, p, "scan:run:dast"),
                "can_use_auth": has_permission(request.user, p, "authprofile:use"),
            }
        )

    def post(self, request, id):
        authorize(request.user, id, "target:edit")
        data = TargetInput(data=request.data)
        data.is_valid(raise_exception=True)
        with transaction.atomic():
            p = Project.objects.select_for_update(no_key=True).get(id=id)
            authorize(request.user, id, "target:edit")
            values = data.validated_data
            value = config()["networks"].get(values["network_ref"], {})
            if str(value.get("project_id")) != str(id):
                raise serializers.ValidationError("Unknown project network binding")
            if "postman" in values:
                values["openapi"] = convert_postman(
                    values.pop("postman"), values.pop("environment", {}), value["origin"]
                )
            target = DastTarget(
                project=p, origin=value["origin"], created_by=request.user, **values
            )
            binding(target)
            target.openapi = validate_openapi(target.openapi, target.origin)
            auth_workflow_profile(target, binding(target))
            target.save()
            AuditEvent.objects.create(
                project=p, actor=request.user, action="dast.target_created", resource_id=target.id
            )
        return Response(target_data(target), status=201)


def workflow_document(target):
    from urllib.parse import parse_qs, urlsplit

    operations, _ = compile_operations(target.openapi)
    suggested = {
        "version": 1,
        "variables": {},
        "steps": [
            {
                "name": op["method"] + " " + op["path"],
                "method": op["method"],
                "path": op["path"],
                "query": parse_qs(urlsplit(op["target"]).query),
                "headers": op["headers"],
                "body": op["body"],
            }
            for op in operations
        ],
    }
    return {
        "revision": target.revision,
        "openapi": target.openapi,
        "history": target.workflow_history,
        "suggested_workflow": suggested,
        "auth_ref": target.auth_ref,
        "auth_profiles": [
            {
                "ref": ref,
                "type": profile.get("type", ""),
                "has_username": bool(profile.get("username")),
            }
            for ref, profile in binding(target, require_verified=False).get("auth", {}).items()
        ],
    }


class TargetWorkflow(APIView):
    def get(self, request, id, target_id):
        authorize(request.user, id, "target:edit")
        target = DastTarget.objects.filter(project_id=id, id=target_id).first()
        if target is None:
            raise Http404
        return Response(workflow_document(target))

    def put(self, request, id, target_id):
        authorize(request.user, id, "target:edit")
        data = request.data
        if (
            not isinstance(data, dict)
            or not {"revision", "openapi", "reason"} <= set(data)
            or set(data) - {"revision", "openapi", "reason", "auth_ref"}
            or (
                "auth_ref" in data
                and (not isinstance(data["auth_ref"], str) or len(data["auth_ref"]) > 100)
            )
            or type(data["revision"]) is not int
            or not isinstance(data["reason"], str)
            or not 3 <= len(data["reason"].strip()) <= 2000
        ):
            raise serializers.ValidationError("Revision, OpenAPI and reason are required")
        with transaction.atomic():
            project = Project.objects.select_for_update(no_key=True).get(pk=id)
            authorize(request.user, id, "target:edit")
            target = (
                DastTarget.objects.select_for_update().filter(project=project, pk=target_id).first()
            )
            if target is None:
                raise Http404
            if target.revision != data["revision"]:
                return Response({"detail": "Цель уже изменена. Обновите сценарий."}, status=409)
            if DastRun.objects.filter(target=target, status__in=["queued", "running"]).exists():
                return Response(
                    {"detail": "Дождитесь завершения или остановите активные запуски цели."},
                    status=409,
                )
            target.openapi = validate_openapi(data["openapi"], target.origin)
            if "auth_ref" in data:
                target.auth_ref = data["auth_ref"]
            auth_workflow_profile(target, binding(target, require_verified=False))
            from .environment_models import EnvironmentOperation
            from .environments import invalidate

            if EnvironmentOperation.objects.filter(
                environment__target=target, status__in=["queued", "running"]
            ).exists():
                raise Conflict("Wait for or cancel the active environment operation")
            invalidate(target)
            target.revision += 1
            target.workflow_history.append(
                {
                    "revision": target.revision,
                    "actor": request.user.username,
                    "reason": data["reason"].strip(),
                    "at": timezone.now().isoformat(),
                }
            )
            target.last_modified_by = request.user
            target.approved_by = None
            target.approved_at = None
            target.approval_reason = ""
            target.save(
                update_fields=[
                    "openapi",
                    "auth_ref",
                    "revision",
                    "workflow_history",
                    "last_modified_by",
                    "approved_by",
                    "approved_at",
                    "approval_reason",
                ]
            )
            AuditEvent.objects.create(
                project=project,
                actor=request.user,
                action="dast.workflow_updated",
                resource_id=target.id,
            )
        return Response(workflow_document(target))


class Approve(APIView):
    def post(self, request, id, target_id):
        authorize(request.user, id, "target:approve")
        with transaction.atomic():
            p = Project.objects.select_for_update(no_key=True).get(id=id)
            authorize(request.user, id, "target:approve")
            t = DastTarget.objects.filter(id=target_id, project=p).first()
            if t is None:
                raise Http404
            from .environment_models import Environment

            if Environment.objects.filter(target=t).exists():
                raise serializers.ValidationError("Use the environment revision approval endpoint")
            if request.user.id in {t.created_by_id, t.last_modified_by_id}:
                raise PermissionDenied("Target creator cannot approve their own target")
            if (
                set(request.data) != {"reason"}
                or not isinstance(request.data["reason"], str)
                or not 3 <= len(request.data["reason"]) <= 2000
            ):
                raise serializers.ValidationError("Approval reason required")
            validate_openapi(t.openapi, t.origin)
            auth_workflow_profile(t, binding(t))
            t.approved_by = request.user
            t.approved_at = timezone.now()
            t.approval_reason = request.data["reason"]
            t.save(update_fields=["approved_by", "approved_at", "approval_reason"])
            AuditEvent.objects.create(
                project=p,
                actor=request.user,
                action="dast.target_approved",
                resource_id=t.id,
            )
        return Response(target_data(t))


class RunInput(StrictInput):
    intensity = serializers.ChoiceField(choices=["low", "medium", "high", "insane"], required=False)
    timeout_seconds = serializers.IntegerField(required=False, min_value=30, max_value=7200)
    template_groups = serializers.ListField(
        child=serializers.RegexField(r"^[a-z0-9-]+$"), required=False, min_length=1, max_length=100
    )
    target_id = serializers.UUIDField()
    scanner = serializers.ChoiceField(choices=sorted(SCANNERS))
    mode = serializers.ChoiceField(
        choices=["baseline", "healthcheck", "scenario", "active", "workflow"], default="baseline"
    )


class Runs(APIView):
    def get(self, request, id):
        authorize(request.user, id, "run:read")
        return Response(
            {
                "results": [
                    run_data(r)
                    for r in DastRun.objects.filter(target__project_id=id).order_by("-created_at")[
                        :100
                    ]
                ]
            }
        )

    def post(self, request, id):
        authorize(request.user, id, "scan:run:dast")
        data = RunInput(data=request.data)
        data.is_valid(raise_exception=True)
        key = request.headers.get("Idempotency-Key", "")
        if not 1 <= len(key) <= 128:
            raise serializers.ValidationError("Idempotency-Key required")
        run, created = queue_run(request.user, id, data.validated_data, key)
        return Response(run_data(run), status=201 if created else 200)


def queue_run(actor, id, options, key, *, batch=None, position=0):
    with transaction.atomic():
        p = Project.objects.select_for_update(no_key=True).get(id=id)
        authorize(actor, id, "scan:run:dast")
        t = DastTarget.objects.filter(id=options["target_id"], project=p).first()
        if t is None:
            raise Http404
        fingerprint = digest(
            {
                "target_revision": t.revision,
                **{k: str(v) for k, v in options.items()},
            }
        )
        old = DastRun.objects.filter(target=t, idempotency_key=key).first()
        if old:
            if old.request_sha256 != fingerprint or old.created_by_id != actor.id:
                raise Conflict()
            return old, False
        if uses_auth(t):
            authorize(actor, id, "authprofile:use")
        if not ready(t):
            raise serializers.ValidationError("Target requires independent approval")
        validate_openapi(t.openapi, t.origin)
        b = binding(t)
        from .environment_models import Environment, EnvironmentOperation

        controlled_baseline = options["scanner"] == "nuclei" and b.get("scanners", {}).get("nuclei", {}).get("controlled_baseline") is True and options["mode"] in {"baseline", "healthcheck"}
        env = Environment.objects.filter(target=t).first()
        if env is not None:
            if (
                env.template.mode == "existing"
                and env.configuration.get("ci_enabled")
                and not b.get("deployment_attestation")
            ):
                raise serializers.ValidationError(
                    "CI environment requires a fresh runner-observed deployment attestation"
                )
            if options["mode"] not in env.configuration["allowed_modes"]:
                raise serializers.ValidationError("Scan mode is not approved for this environment")
            if EnvironmentOperation.objects.filter(
                environment=env, status__in=["queued", "running"]
            ).exists():
                raise Conflict("Environment operation is active")
            if (
                env.template.mode == "existing"
                and options["scanner"] != "zap"
                and options["mode"] != "active"
                and not controlled_baseline
            ):
                raise serializers.ValidationError(
                    "The controlled gateway requires ZAP or an active scanner profile"
                )
        runner_auth(t, b)
        if (
            t.origin.startswith("https://")
            and options["scanner"] != "zap"
            and options["mode"] != "active"
            and not controlled_baseline
        ):
            raise serializers.ValidationError(
                "HTTPS requires the certificate-verified passive ZAP collector"
            )
        if options["mode"] == "scenario" and (
            options["scanner"] != "zap"
            or not t.origin.startswith("https://")
            or not scenario_paths(t.openapi)
        ):
            raise serializers.ValidationError(
                "Scenario requires HTTPS and an approved GET sequence"
            )
        profile = b.get("scanners", {}).get(options["scanner"])
        if options["mode"] in {"active", "workflow"}:
            if options["mode"] not in b.get("allowed_modes", []):
                raise serializers.ValidationError("Mode is not enabled in this target binding")

            operations, skipped = compile_operations(t.openapi)
            if options["mode"] == "workflow" and (options["scanner"] != "zap" or not operations):
                raise serializers.ValidationError("Workflow requires ZAP and approved operations")
            if options["mode"] == "active" and options["scanner"] != "nikto":
                profile = (profile or {}).get("active")
        elif options["scanner"] == "nikto":
            raise serializers.ValidationError("Nikto requires active mode")
        if (
            not profile
            or not profile.get("image")
            or "@sha256:" not in profile["image"]
            or not profile.get("license_reviewed")
        ):
            raise serializers.ValidationError("Scanner profile is not verified")
        approved_options = env.configuration.get("scan_options", {}).get(options["scanner"], {}) if env else {}
        if options["mode"] == "active":
            options = {**approved_options, **options}
            if options.get("timeout_seconds", 30) > approved_options.get("timeout_seconds", 7200):
                raise serializers.ValidationError("Duration exceeds the approved target settings")
            from .dast_scan_options import STRENGTHS
            if "intensity" in options:
                if options["scanner"] != "zap":
                    raise serializers.ValidationError("Intensity is a ZAP option")
                maximum = approved_options.get("intensity", "insane")
                if STRENGTHS.index(options["intensity"]) > STRENGTHS.index(maximum):
                    raise serializers.ValidationError("Intensity exceeds the approved target settings")
                profile = {**profile, "intensity": options["intensity"]}
            if approved_options.get("template_groups") and not set(options.get("template_groups", [])) <= set(approved_options["template_groups"]):
                raise serializers.ValidationError("Nuclei groups exceed the approved target settings")
        elif "intensity" in options:
            raise serializers.ValidationError("Intensity requires active ZAP analysis")
        if "timeout_seconds" in options:
            if options["mode"] != "active" or options["timeout_seconds"] > profile.get(
                "timeout_seconds", 1800
            ):
                raise serializers.ValidationError("Time budget exceeds the active scanner profile")
            profile = {**profile, "timeout_seconds": options["timeout_seconds"]}
        if "template_groups" in options:
            selected = options["template_groups"]
            if (
                options["mode"] != "active"
                or options["scanner"] != "nuclei"
                or len(selected) != len(set(selected))
                or not set(selected) <= set(profile.get("template_groups", []))
            ):
                raise serializers.ValidationError("Choose verified Nuclei template groups")
            profile = {
                **profile,
                "template_groups": sorted(selected),
                "rule_count": sum(
                    profile.get("group_counts", {}).get(group, 0) for group in selected
                ),
            }
        active = DastRun.objects.filter(target__project=p, target__network_ref=t.network_ref, status__in=["queued", "running"])
        if batch is not None:
            active = active.exclude(batch=batch)
        if active.exists():
            raise Conflict("Another scan is active for this target")
        from .dast_gates import binding_fingerprint

        r = DastRun.objects.create(
            batch=batch, batch_position=position,
            target=t,
            created_by=actor,
            target_revision=t.revision,
            scanner=options["scanner"],
            profile={
                **profile,
                **({"deployment": b["deployment"]} if "deployment" in b else {}),
                **(
                    {"deployment_attestation": b["deployment_attestation"]}
                    if "deployment_attestation" in b
                    else {}
                ),
                "mode": options["mode"],
                "max_rps": t.max_rps,
                "openapi_sha256": digest(t.openapi),
                "binding_sha256": binding_fingerprint(t),
            },
            idempotency_key=key,
            request_sha256=fingerprint,
        )
        AuditEvent.objects.create(project=p, actor=actor, action="dast.queued", resource_id=r.id)
    return r, True


class Cancel(APIView):
    def post(self, request, id, run_id):
        authorize(request.user, id, "scan:run:dast")
        with transaction.atomic():
            p = Project.objects.select_for_update(no_key=True).get(id=id)
            authorize(request.user, id, "scan:run:dast")
            r = DastRun.objects.filter(id=run_id, target__project=p).first()
            if not r:
                raise Http404
            if r.status in {"queued", "running"}:
                r.status = "cancelled"
                r.cancelled_at = timezone.now()
                r.finished_at = timezone.now()
                r.coverage = "partial"
                r.save()
                AuditEvent.objects.create(
                    project=p, actor=request.user, action="dast.cancelled", resource_id=r.id
                )
        return Response(run_data(r))


class Internal(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def dispatch(self, *args, **kwargs):
        with transaction.atomic():
            return super().dispatch(*args, **kwargs)

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
        if "run_id" not in kwargs:
            self.runner = authenticate(token, lock=True)
            return
        try:
            claims = signing.loads(token, salt="dast-attempt", max_age=7260)
            initial = DastRun.objects.select_related("target").get(id=kwargs["run_id"])
            Project.objects.select_for_update(no_key=True).get(id=initial.target.project_id)
            current = DastRun.objects.get(id=initial.id)
            runner = RunnerIdentity.objects.select_for_update().get(id=current.runner_id)
            r = (
                DastRun.objects.select_for_update(of=("self",))
                .select_related("target")
                .get(id=current.id)
            )
            if (
                not usable(runner)
                or not runner_pools.worker_permits(runner, r.target.project_id)
                or (hasattr(r.target, "environment") and not runner_pools.environment_worker(r.target.environment, runner))
                or runner.revision != r.runner_revision
                or claims
                != {
                    "run": str(r.id),
                    "runner": str(runner.id),
                    "revision": runner.revision,
                    "target_revision": r.target_revision,
                }
                or (r.status != "running" and not isinstance(self, Complete))
                or r.deadline <= timezone.now()
                or r.target.revision != r.target_revision
                or not ready(r.target)
                or (
                    uses_auth(r.target)
                    and (
                        not has_permission(r.created_by, r.target.project, "authprofile:use")
                        or not has_permission(
                            runner.created_by, r.target.project, "authprofile:use"
                        )
                    )
                )
                or r.profile.get("binding_sha256")
                != __import__(
                    "core.dast_gates", fromlist=["binding_fingerprint"]
                ).binding_fingerprint(r.target)
            ):
                raise ValueError()
            self.run, self.runner = r, runner
        except (
            signing.BadSignature,
            ValueError,
            TypeError,
            DastRun.DoesNotExist,
            RunnerIdentity.DoesNotExist,
        ):
            raise AuthenticationFailed("DAST capability expired or revoked") from None


class Lease(Internal):
    def post(self, request):
        if (
            not isinstance(request.data, dict)
            or set(request.data) - {"scanners", "capabilities"}
            or "scanners" not in request.data
            or not isinstance(request.data.get("capabilities", []), list)
            or len(request.data.get("capabilities", [])) > 4
            or any(
                c
                not in {
                    "stateful_workflow_v1",
                    "api_auth_workflow_v1",
                    "environment_gateway_v1",
                    "external_deployment_attestation_v1",
                }
                for c in request.data.get("capabilities", [])
            )
            or not isinstance(request.data["scanners"], list)
            or any(not isinstance(s, str) for s in request.data["scanners"])
        ):
            raise serializers.ValidationError("Invalid capabilities")
        scanners = set(request.data.get("scanners", []))
        if not scanners or not scanners <= SCANNERS or not scanners <= set(self.runner.scanners):
            raise serializers.ValidationError("Scanner not enrolled")
        runner_pools.touch(self.runner)
        if not runner_pools.available(self.runner):
            return Response(status=204)
        # No automatic retry: active DAST may change target state.
        expired = DastRun.objects.filter(
            target__project_id__in=runner_pools.worker_projects(self.runner), status="running", deadline__lte=timezone.now()
        )
        expired.update(
            status="timed_out",
            coverage="partial",
            diagnostic_code="lease_expired",
            finished_at=timezone.now(),
        )
        from django.db.models import Q

        assignment = Q(target__environment__isnull=True) | Q(target__environment__runner=self.runner, target__environment__pool__isnull=True) | Q(target__environment__configuration__project_runners=True)
        if self.runner.pool_id:
            assignment |= Q(target__environment__pool_id=self.runner.pool_id)
        from django.db.models import Exists, OuterRef
        earlier = DastRun.objects.filter(target__project_id=OuterRef("target__project_id"), target__network_ref=OuterRef("target__network_ref"), status__in=["queued", "running"]).filter(Q(status="running") | Q(created_at__lt=OuterRef("created_at")) | Q(created_at=OuterRef("created_at"), batch_position__lt=OuterRef("batch_position")))
        candidates = DastRun.objects.filter(assignment).annotate(has_predecessor=Exists(earlier)).filter(has_predecessor=False)
        if "environment_gateway_v1" not in request.data.get("capabilities", []):
            candidates = candidates.filter(target__environment__isnull=True)
        if "stateful_workflow_v1" not in request.data.get("capabilities", []):
            candidates = candidates.exclude(
                profile__mode="workflow", target__openapi__has_key="x-asoc-workflow"
            )
        if "api_auth_workflow_v1" not in request.data.get("capabilities", []):
            candidates = candidates.exclude(target__openapi__has_key="x-asoc-auth-workflow")
        if "external_deployment_attestation_v1" not in request.data.get("capabilities", []):
            candidates = candidates.exclude(profile__has_key="deployment_attestation")
        rows = (
            candidates.select_for_update(skip_locked=True, of=("self",))
            .filter(target__project_id__in=runner_pools.worker_projects(self.runner), status="queued", scanner__in=scanners)
            .select_related("target")
            .order_by("created_at")
        )
        # An incompatible worker must leave the job queued for an eligible worker.
        r = next((row for row in rows
                  if (not hasattr(row.target, "environment")
                      or runner_pools.environment_worker(row.target.environment, self.runner))
                  and (not uses_auth(row.target)
                       or has_permission(self.runner.created_by, row.target.project, "authprofile:use"))), None)
        if r is None:
            return Response(status=204)
        from .dast_gates import binding_fingerprint

        if (
            not ready(r.target)
            or not runner_pools.worker_permits(self.runner, r.target.project_id)
            or r.target.revision != r.target_revision
            or r.profile.get("binding_sha256") != binding_fingerprint(r.target)
        ):
            r.status = "failed"
            r.diagnostic_code = "target_approval_changed"
            r.finished_at = timezone.now()
            r.save()
            return Response(status=204)
        if uses_auth(r.target) and (
            not has_permission(r.created_by, r.target.project, "authprofile:use")
            or not has_permission(self.runner.created_by, r.target.project, "authprofile:use")
        ):
            r.status = "failed"
            r.coverage = "partial"
            r.diagnostic_code = "authprofile_use_denied"
            r.finished_at = timezone.now()
            r.save()
            return Response(status=204)
        b = binding(r.target)
        try:
            auth = runner_auth(r.target, b)
        except serializers.ValidationError:
            r.status = "failed"
            r.coverage = "partial"
            r.diagnostic_code = "target_login_expired"
            r.finished_at = timezone.now()
            r.save()
            return Response(status=204)
        r.status = "running"
        r.runner = self.runner
        r.runner_revision = self.runner.revision
        r.deadline = timezone.now() + timedelta(
            seconds=min(7200, max(270, int(r.profile.get("timeout_seconds", 270)))) + 60
        )
        r.save()
        token = signing.dumps(
            {
                "run": str(r.id),
                "runner": str(self.runner.id),
                "revision": self.runner.revision,
                "target_revision": r.target_revision,
            },
            salt="dast-attempt",
        )
        return Response(
            {
                "run_id": str(r.id),
                **({"pool_provision": {
                    "target_id": str(r.target_id), "revision": r.target_revision,
                    "origin": r.target.origin, "configuration": r.target.environment.configuration,
                    "template": {k:v for k,v in __import__("core.environments", fromlist=["resolved_template"]).resolved_template(r.target.environment).items() if k != "auth"},
                }} if hasattr(r.target, "environment") and (self.runner.pool_id or r.target.environment.configuration.get("project_runners")) else {}),
                "capability": token,
                "deadline": r.deadline.isoformat(),
                "origin": r.target.origin,
                "profile": r.profile,
                "scanner": r.scanner,
                "network": b["network"],
                "target_container": b["target_container"],
                "auth": auth,
                "openapi": r.target.openapi,
                **{
                    key: b[key]
                    for key in [
                        "connection",
                        "gateway_egress_network",
                        "environment_revision",
                        "runtime_image",
                        "application_image",
                        "deployment_probe",
                        "deployment_attestation",
                    ]
                    if key in b
                },
                **(
                    {"tls_ca_pem": b["tls_ca_pem"]}
                    if r.target.origin.startswith("https://")
                    else {}
                ),
            }
        )


class State(Internal):
    def post(self, request, run_id):
        return Response({"status": self.run.status, "deadline": self.run.deadline})


class Complete(Internal):
    @transaction.atomic
    def post(self, request, run_id):
        r = self.run
        body = request.data
        if (
            not isinstance(body, dict)
            or set(body) - {"status", "diagnostic_code", "results", "report_sha256", "health"}
            or not isinstance(body.get("status"), str)
            or body.get("status") not in {"completed", "partial", "failed"}
            or not isinstance(body.get("results", []), list)
            or len(body.get("results", [])) > 1000
        ):
            raise serializers.ValidationError("Invalid DAST report envelope")
        health = body.get("health", {})
        if (
            not isinstance(health, dict)
            or set(health)
            - {
                "status_code",
                "auth_verified",
                "latency_ms",
                "deployment",
                "deployment_attestation",
                "scenario",
                "active",
                "workflow",
                "auth_workflow",
            }
            or (
                health
                and (
                    (
                        (
                            "status_code" not in health
                            and not (
                                body["status"] == "failed"
                                and (
                                    "auth_workflow" in health or "deployment_attestation" in health
                                )
                            )
                        )
                        or (
                            "status_code" in health
                            and (
                                type(health["status_code"]) is not int
                                or not 100 <= health["status_code"] <= 599
                            )
                        )
                    )
                    or type(health.get("auth_verified")) is not bool
                )
            )
        ):
            raise serializers.ValidationError("Invalid health evidence")
        if "scenario" in health or (
            r.profile.get("mode") == "scenario" and body["status"] in {"completed", "partial"}
        ):
            steps = health.get("scenario")
            paths = scenario_paths(r.target.openapi)
            if (
                r.profile.get("mode") != "scenario"
                or not isinstance(steps, list)
                or not paths
                or len(steps) != len(paths)
                or any(
                    not isinstance(step, dict)
                    or set(step) != {"path", "status"}
                    or step["path"] != path
                    or type(step["status"]) is not int
                    or not 100 <= step["status"] <= 599
                    for step, path in zip(steps, paths)
                )
                or (
                    body["status"] == "completed"
                    and (
                        classify(r.target.openapi).skipped
                        or any(not 200 <= step["status"] < 300 for step in steps)
                    )
                )
            ):
                raise serializers.ValidationError("Invalid ordered scenario evidence")
        from .deployment_attestations import validate_scan_evidence

        validate_scan_evidence(r, health, body["status"])
        expected = r.profile.get("deployment")
        observed = health.get("deployment")
        if "deployment" in health or (expected and body["status"] in {"completed", "partial"}):
            if (
                not expected
                or not isinstance(observed, dict)
                or set(observed) != set(expected) | {"container_id"}
                or any(observed.get(key) != value for key, value in expected.items())
                or not isinstance(observed.get("container_id"), str)
                or not re.fullmatch(r"[a-f0-9]{64}", observed["container_id"])
            ):
                raise serializers.ValidationError("Invalid deployment evidence")
        if "latency_ms" in health and (
            type(health["latency_ms"]) not in {int, float}
            or not 0 <= health["latency_ms"] <= 10000000
        ):
            raise serializers.ValidationError("Invalid latency")

        recipe = r.target.openapi.get("x-asoc-auth-workflow")
        if "auth_workflow" in health:
            from services.dast.auth_workflow import compile_auth_recipe
            from services.dast.workflow import valid_evidence

            evidence = health["auth_workflow"]
            if (
                not recipe
                or not isinstance(evidence, dict)
                or set(evidence) != {"steps", "refreshes", "verified"}
                or type(evidence.get("refreshes")) is not int
                or not 0 <= evidence["refreshes"] <= recipe.get("max_refreshes", 3)
                or type(evidence.get("verified")) is not bool
                or not (
                    valid_evidence(evidence["steps"], compile_auth_recipe(recipe))
                    or (
                        body["status"] == "failed"
                        and evidence["steps"] == []
                        and evidence["verified"] is False
                    )
                )
            ):
                raise serializers.ValidationError("Invalid authentication workflow evidence")
        if recipe and body["status"] in {"completed", "partial"}:
            evidence = health.get("auth_workflow", {})
            if (
                not evidence.get("verified")
                or health.get("auth_verified") is not True
                or any(step["outcome"] != "passed" for step in evidence.get("steps", []))
            ):
                raise serializers.ValidationError(
                    "Authentication workflow must verify identity before scanning"
                )
        operation_spec = r.target.openapi
        if r.profile.get("mode") == "active":
            operation_spec = {k: v for k, v in operation_spec.items() if k != "x-asoc-workflow"}
        operations, skipped_operations = compile_operations(operation_spec)
        if "active" in health:
            evidence = health["active"]
            if (
                r.profile.get("mode") != "active"
                or not isinstance(evidence, dict)
                or set(evidence) - {"blocked_reasons"} != {"rules", "forwarded", "blocked", "completed"}
                or any(
                    type(evidence.get(k)) is not int or not 0 <= evidence[k] <= 100000000
                    for k in ["rules", "forwarded", "blocked"]
                )
                or type(evidence.get("completed")) is not bool
            ):
                raise serializers.ValidationError("Invalid active coverage evidence")
            if "blocked_reasons" in evidence:
                reasons = evidence["blocked_reasons"]
                if (
                    not isinstance(reasons, dict)
                    or set(reasons) - {
                        "request_scope", "request_body_limit", "excluded_path", "baseline_scope",
                        "connection_closed", "upstream_unavailable", "invalid_request",
                        "gateway_failure", "connect_forbidden",
                    }
                    or any(type(v) is not int or v <= 0 for v in reasons.values())
                    or sum(reasons.values()) != evidence["blocked"]
                ):
                    raise serializers.ValidationError("Invalid active boundary diagnostics")
        if "workflow" in health:
            from services.dast.workflow import valid_evidence

            evidence = health["workflow"]
            if r.profile.get("mode") != "workflow" or not valid_evidence(evidence, operations):
                raise serializers.ValidationError("Invalid workflow evidence")
        if body["status"] in {"completed", "partial"}:
            mode = r.profile.get("mode")
            if mode in {"active", "workflow"} and mode not in health:
                raise serializers.ValidationError("Mode requires coverage evidence")
            if (
                body["status"] == "completed"
                and mode in {"active", "workflow"}
                and (
                    skipped_operations
                    or (
                        mode == "active"
                        and (not health[mode]["completed"] or health[mode]["blocked"] > 0)
                    )
                    or (
                        mode == "workflow"
                        and any(
                            step.get(
                                "outcome",
                                "passed"
                                if step["status"] is not None and 200 <= step["status"] < 300
                                else "failed",
                            )
                            != "passed"
                            for step in health[mode]
                        )
                    )
                )
            ):
                raise serializers.ValidationError("Incomplete operations require partial coverage")
        diagnostic = body.get("diagnostic_code", "")
        if not isinstance(diagnostic, str) or diagnostic not in {
            "",
            "healthcheck_ok",
            "baseline_get_only",
            "scenario_partial",
            "active_partial",
            "workflow_partial",
            "auth_workflow_failed",
            "auth_identity_mismatch",
            "auth_token_missing",
            "auth_refresh_exhausted",
            "zap_start_timeout",
            "zap_start_failed",
            "deployment_probe_failed",
            "deployment_changed",
            "deployment_expired",
            "runtime_boundaryerror",
            "runtime_runtimeerror",
            "runtime_valueerror",
            "runtime_urlerror",
            "runtime_httperror",
            "runtime_timeouterror",
            "runtime_oserror",
        }:
            raise serializers.ValidationError("Unknown diagnostic code")
        if body["status"] == "completed" and (
            not health
            or not 200 <= health["status_code"] < 300
            or (uses_auth(r.target) and health["auth_verified"] is not True)
        ):
            raise serializers.ValidationError(
                "Completed run requires valid target/auth preflight evidence"
            )
        if (
            body["status"] == "completed"
            and r.profile.get("mode") == "baseline"
            and classify(r.target.openapi).skipped
        ):
            raise serializers.ValidationError(
                "Unsupported OpenAPI operations require partial coverage"
            )
        rows = body.get("results", [])
        if rows and r.profile.get("mode") in {"healthcheck", "scenario", "workflow"}:
            raise serializers.ValidationError("Health checks cannot produce findings")
        approved_paths = set(classify(r.target.openapi).paths)
        sanitized = []
        auth = runner_auth(r.target, binding(r.target)) if rows else None
        secrets = [
            value
            for value in [
                (auth or {}).get("value", ""),
                *(auth or {}).get("secret_variables", {}).values(),
            ]
            if value
        ]

        def redact(value):
            for secret in secrets:
                value = value.replace(secret, "[REDACTED]")
            return value

        for item in rows:
            if not isinstance(item, dict) or set(item) - {
                "template_id",
                "title",
                "severity",
                "endpoint",
                "method",
                "cwe",
                "description",
                "remediation",
                "matcher",
                "http_request",
                "http_response",
            }:
                raise serializers.ValidationError("Unexpected report fields")
            if (
                not isinstance(item.get("severity"), str)
                or item.get("severity")
                not in (
                    {"info", "low", "medium", "high", "critical", "unknown"}
                    if r.profile.get("mode") == "active"
                    else {"info", "low", "medium", "high", "critical"}
                )
                or not all(
                    isinstance(item.get(k), str) and 0 < len(item[k]) <= 1000
                    for k in ["template_id", "title", "endpoint"]
                )
            ):
                raise serializers.ValidationError("Invalid normalized result")
            try:
                endpoint = urlsplit(item["endpoint"])
            except ValueError:
                raise serializers.ValidationError("Invalid endpoint") from None
            origin = urlsplit(r.target.origin)
            if (
                (endpoint.scheme, endpoint.netloc) != (origin.scheme, origin.netloc)
                or endpoint.query
                or endpoint.fragment
                or (
                    excluded_path(
                        r.target.openapi.get("x-asoc-excluded-paths", []), endpoint.path or "/"
                    )
                    if r.profile.get("mode") == "active"
                    else (endpoint.path or "/") not in approved_paths
                )
                or endpoint.username
                or endpoint.password
            ):
                raise serializers.ValidationError("Out-of-scope result")
            valid_method = (
                (
                    isinstance(item.get("method", "UNKNOWN"), str)
                    and bool(
                        re.fullmatch(r"[A-Z][A-Z0-9_, /-]{0,79}", item.get("method", "UNKNOWN"))
                    )
                )
                if r.profile.get("mode") == "active"
                else item.get("method", "GET") == "GET"
            )
            if (
                any(not isinstance(v, str) or len(v) > 4000 for v in item.values())
                or not valid_method
            ):
                raise serializers.ValidationError(
                    "Invalid result text or HTTP method for this scan mode"
                )
            try:
                if any("\x00" in v for v in item.values()):
                    raise ValueError()
                for value in item.values():
                    value.encode("utf-8", errors="strict")
            except (ValueError, UnicodeError):
                raise serializers.ValidationError("Invalid result text") from None
            sanitized.append({k: redact(v) for k, v in item.items()})
        finalized = digest(
            {
                "results": sanitized,
                "health": health,
                "diagnostic_code": diagnostic,
                "status": body["status"],
            }
        )
        if r.finished_at:
            if r.finalize_sha256 != finalized:
                raise Conflict("DAST result already finalized")
            return Response(run_data(r))
        for item in sanitized:
            fingerprint = digest(
                {
                    "target": str(r.target_id),
                    "revision": r.target_revision,
                    "auth_ref": r.target.auth_ref,
                    "scanner": r.scanner,
                    "template": item["template_id"],
                    "method": item.get("method", "GET"),
                    "endpoint": item["endpoint"],
                }
            )
            finding, _ = Finding.objects.get_or_create(
                project=r.target.project,
                fingerprint=fingerprint,
                fingerprint_version="dast-v1",
                defaults={
                    "title": item["title"][:200],
                    "rule_id": item["template_id"][:200],
                    "path": item["endpoint"],
                    "severity": item["severity"],
                },
            )
            levels = {"unknown": -1, "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
            if levels.get(item["severity"], -1) > levels.get(finding.severity, -1):
                finding.severity = item["severity"]
            if finding.status == "resolved":
                finding.status = "reopened"
                finding.triage_revision += 1
                AuditEvent.objects.create(
                    project=r.target.project,
                    actor=r.created_by,
                    action="dast.finding_reopened",
                    resource_id=finding.id,
                )
            finding.save()
            DastOccurrence.objects.get_or_create(
                run=r,
                finding=finding,
                defaults={
                    "template_id": item["template_id"][:200],
                    "endpoint": item["endpoint"],
                    "method": item.get("method", "GET")[:10],
                    "cwe": item.get("cwe", "")[:30],
                    "description": item.get("description", "")[:2000],
                    "remediation": item.get("remediation", "")[:2000],
                    "evidence": {
                        "severity": item["severity"],
                        "title": item["title"],
                        "profile_sha256": digest(r.profile),
                        "matcher": item.get("matcher", "")[:200],
                        **({"http_request": item["http_request"], "http_response": item["http_response"]}
                           if "http_request" in item and "http_response" in item else {}),
                        "deployment_provenance": "image_revision_observed"
                        if observed
                        else "unknown",
                        **({"deployment": observed} if observed else {}),
                    },
                },
            )
        r.status = body["status"]
        r.coverage = "complete" if r.status == "completed" else "partial"
        r.diagnostic_code = diagnostic
        r.finished_at = timezone.now()
        r.health = health
        r.report_sha256 = digest(sanitized)
        r.finalize_sha256 = finalized
        r.save()
        AuditEvent.objects.create(
            project=r.target.project,
            actor=r.created_by,
            action="dast.finished",
            resource_id=r.id,
        )
        return Response(run_data(r))


def reap_expired():
    ids = list(
        DastRun.objects.filter(status="running", deadline__lte=timezone.now()).values_list(
            "id", "target__project_id"
        )[:100]
    )
    for run_id, project_id in ids:
        with transaction.atomic():
            p = (
                Project.objects.select_for_update(skip_locked=True, no_key=True)
                .filter(id=project_id)
                .first()
            )
            if p is None:
                continue
            row = (
                DastRun.objects.select_for_update(skip_locked=True)
                .filter(id=run_id, status="running", deadline__lte=timezone.now())
                .first()
            )
            if row:
                row.status = "timed_out"
                row.coverage = "partial"
                row.diagnostic_code = "lease_expired"
                row.finished_at = timezone.now()
                row.save()
                AuditEvent.objects.create(
                    project=p, actor=row.created_by, action="dast.timed_out", resource_id=row.id
                )


class BatchInput(StrictInput):
    target_id = serializers.UUIDField()
    checks = serializers.ListField(child=serializers.DictField(), min_length=1, max_length=10)

    def validate(self, data):
        checks = []
        for check in data["checks"]:
            if "target_id" in check:
                raise serializers.ValidationError("Target is defined for the entire batch")
            form = RunInput(data={**check, "target_id": str(data["target_id"])})
            form.is_valid(raise_exception=True)
            checks.append(form.validated_data)
        pairs = [(c["scanner"], c["mode"]) for c in checks]
        if len(pairs) != len(set(pairs)):
            raise serializers.ValidationError("Duplicate scanner and mode in the batch")
        data["checks"] = checks
        return data


class Batches(APIView):
    def post(self, request, id):
        from .dast_models import DastBatch
        authorize(request.user, id, "scan:run:dast")
        form = BatchInput(data=request.data)
        form.is_valid(raise_exception=True)
        key = request.headers.get("Idempotency-Key", "")
        if not 1 <= len(key) <= 128:
            raise serializers.ValidationError("Idempotency-Key required")
        payload = form.validated_data
        fingerprint = digest(json.loads(json.dumps(payload, default=str)))
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=id)
            target = DastTarget.objects.filter(pk=payload["target_id"], project_id=id).first()
            if not target:
                raise Http404
            old = DastBatch.objects.filter(target=target, idempotency_key=key).first()
            if old:
                if old.created_by_id != request.user.id or old.request_sha256 != fingerprint:
                    raise Conflict("Batch request differs from the original")
                return Response({"id": str(old.id), "results": [run_data(r) for r in old.runs.order_by("batch_position")]})
            batch = DastBatch.objects.create(target=target, created_by=request.user, idempotency_key=key, request_sha256=fingerprint)
            rows = []
            for i, options in enumerate(payload["checks"]):
                run, _ = queue_run(request.user, id, options, f"batch:{batch.id}:{i}", batch=batch, position=i)
                rows.append(run_data(run))
        return Response({"id": str(batch.id), "results": rows}, status=201)


class CancelBatch(APIView):
    def post(self, request, id, batch_id):
        from .dast_models import DastBatch
        authorize(request.user, id, "scan:run:dast")
        if request.data:
            raise serializers.ValidationError("No fields accepted")
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(pk=id)
            batch = DastBatch.objects.filter(pk=batch_id, target__project_id=id).first()
            if not batch:
                raise Http404
            rows = [Cancel().post(request, id, r.id).data for r in batch.runs.order_by("batch_position")]
        return Response({"id": str(batch.id), "results": rows})
