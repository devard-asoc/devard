"""Project-scoped SonarScanner submissions for user-initiated and CI runs."""

import hashlib
import json
import os
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import transaction
from django.http import FileResponse, Http404
from django.utils import timezone
from rest_framework import serializers
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from services.sonar.languages import PROFILE, dotnet_project, supported

from . import runner_pools
from .authorization import (
    accessible_projects,
    authorize,
    can_run_all_static,
    has_permission,
    require_all_static,
)
from .gitlab import allowed_ref
from .integration_http import Unavailable, project_binding
from .models import AuditEvent, Project, ScanRun
from .runner_identities import authenticate
from .services import Conflict
from .storage import MAX_SOURCE, store
from .tracker_models import SonarSubmission

IMAGE = re.compile(r"sonarsource/sonar-scanner-cli@sha256:[a-f0-9]{64}")
NAME = re.compile(r"[A-Za-z0-9_-]{1,100}")
PROJECT_KEY = re.compile(r"[A-Za-z0-9_.:-]{1,400}")
ACTIVE = ("queued", "running")


def binding(project):
    path = Path(os.environ.get("APPSEC_SONAR_CONFIG", settings.BASE_DIR / ".local/sonar.json"))
    return project_binding(path, project)


def effective_binding(run, ci_ref=None):
    cfg = binding(run.project)
    if cfg and cfg.get("managed_starter") is True:
        source = run.snapshot.origin
        if source.get("kind") != "gitlab":
            return None
        # This installer-owned Sonar project belongs exclusively to the ASOC project.
        # Preserve ref isolation and exact SHA/analysis binding.
        cfg = {**cfg, "gitlab_project_id": source.get("remote_project_id"),
            "gitlab_instance_url": source.get("instance_url")}
    return _for_ref(run, cfg, ci_ref)


def _for_ref(run, cfg, ci_ref):
    if not cfg or ci_ref is None or ci_ref == "refs/heads/" + str(cfg.get("gitlab_ref")):
        return cfg
    destinations = cfg.get("ci_ref_projects", {})
    if not isinstance(destinations, dict):
        return None
    project_key = destinations.get(ci_ref)
    if not isinstance(project_key, str) or project_key == cfg.get("project_key"):
        return None
    # Isolate each alternate ref in its own Sonar project even on Community editions.
    if list(destinations.values()).count(project_key) != 1:
        return None
    return {**cfg, "gitlab_ref": run.snapshot.origin["ref"], "project_key": project_key}


def options(run, ci_ref=None):
    return _options_for_binding(run, effective_binding(run, ci_ref))


def _options_for_binding(run, cfg):
    from .build_profiles import for_project

    source = run.snapshot.origin
    if not cfg or not isinstance(cfg.get("submission"), dict) or not isinstance(source, dict):
        return None
    submit = cfg["submission"]
    if (
        not IMAGE.fullmatch(str(submit.get("image", "")))
        or not isinstance(submit.get("server_ref"), str)
        or not NAME.fullmatch(submit["server_ref"])
        or not isinstance(cfg.get("project_key"), str)
        or not PROJECT_KEY.fullmatch(cfg["project_key"])
        or source.get("kind") != "gitlab"
        or type(source.get("remote_project_id")) is not int
        or type(cfg.get("gitlab_project_id")) is not int
        or not isinstance(cfg.get("gitlab_ref"), str)
        or not isinstance(cfg.get("gitlab_instance_url"), str)
        or (source.get("remote_project_id"), source.get("instance_url"), source.get("ref"))
        != (cfg["gitlab_project_id"], cfg["gitlab_instance_url"], cfg["gitlab_ref"])
        or not isinstance(source.get("commit_sha"), str)
        or not re.fullmatch(r"[a-f0-9]{40}", source["commit_sha"])
    ):
        return None
    build = for_project(run.project_id, "sonar")
    dotnet = dotnet_project(run.snapshot.manifest)
    image = build.get("image") or (submit.get("dotnet_image") if dotnet else submit["image"])
    if not isinstance(image, str) or not re.fullmatch(
        r"(?:[a-z0-9./:_-]+@)?sha256:[a-f0-9]{64}", image
    ):
        return None
    return {
        "image": image,
        "server_ref": submit["server_ref"],
        "project_key": cfg["project_key"],
        "project_id": str(run.project_id),
        "archive_sha256": run.snapshot.archive_sha256,
        "commit_sha": source["commit_sha"],
        "report_origin": cfg["origin"],
        "profile": "dotnet-build-v1" if dotnet else PROFILE,
        **({"build": build} if build else {}),
    }


def fingerprint(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _owner_key(run_id):
    return uuid.uuid5(run_id, "devard/owner-static/sonar")


@dataclass(frozen=True, repr=False)
class _OwnerTarget:
    config: dict
    options: dict
    digest: str


def _owner_target(run, cfg):
    """Only a GitLab branch with its own operator-approved destination is eligible."""
    source = run.snapshot.origin
    ref = source.get("ref")
    if (
        not cfg
        or source.get("kind") != "gitlab"
        or source.get("ref_type", "branch") != "branch"
        or source.get("merge_request")
        or not allowed_ref(ref, ["*"])
        or not allowed_ref(cfg.get("gitlab_ref"), ["*"])
        or not isinstance(cfg.get("project_key"), str)
        or not PROJECT_KEY.fullmatch(cfg["project_key"])
    ):
        return None
    target = _for_ref(run, cfg, "refs/heads/" + ref)
    opts = _options_for_binding(run, target)
    if not opts:
        return None
    # Keep the original primary-branch digest. For alternate projects also bind
    # the full ref so changes to the mapping cannot retarget a queued submission.
    digest = fingerprint(opts if ref == cfg["gitlab_ref"] else {"ref": ref, "options": opts})
    return _OwnerTarget(target, opts, digest)


def _is_owner_submission(job):
    return (
        job.ci_evidence is None
        and job.requested_by_id == job.run.created_by_id
        and job.request_key == _owner_key(job.run_id)
    )


def summary_binding(run):
    """Only a recorded owner submission can select a branch-specific summary."""
    digest = (
        SonarSubmission.objects.filter(
            run=run,
            request_key=_owner_key(run.id),
            requested_by_id=run.created_by_id,
            ci_evidence__isnull=True,
        )
        .values_list("binding_hash", flat=True)
        .first()
    )
    if not digest:
        return binding(run.project)
    target = _owner_target(run, effective_binding(run))
    return target.config if target and target.digest == digest else None


def bound_options(job):
    if _is_owner_submission(job):
        if not can_run_all_static(job.requested_by, job.run.project):
            return None
        target = _owner_target(job.run, effective_binding(job.run))
        return target.options if target and target.digest == job.binding_hash else None
    opts = options(job.run, (job.ci_evidence or {}).get("ci_ref"))
    if opts:
        for candidate in (opts, {**opts, "profile": "python-static-v1"}):
            if job.binding_hash == fingerprint(candidate):
                return candidate
    return None


def allowed(user, project):
    return all(has_permission(user, project, p) for p in ("scan:run:static", "source:read"))


def data(job):
    return {
        "id": str(job.id),
        "status": job.status,
        "created_at": job.created_at,
        "finished_at": job.finished_at,
        "ce_task_id": job.ce_task_id or None,
    }


def finish(job, status):
    job.status = status
    job.finished_at = timezone.now()
    job.save(update_fields=["status", "ce_task_id", "finished_at"])


def reap(project):
    SonarSubmission.objects.filter(
        run__project=project, status="running", deadline__lte=timezone.now()
    ).update(status="interrupted", finished_at=timezone.now())
    SonarSubmission.objects.filter(
        run__project=project, status="queued", created_at__lt=timezone.now() - timedelta(hours=1)
    ).update(status="expired", finished_at=timezone.now())


def _previous_submission(run, actor, key):
    previous = SonarSubmission.objects.filter(run=run, request_key=key).first()
    if previous and previous.requested_by_id != actor.id:
        raise Conflict()
    return previous


def _busy(run, *, owner):
    active = SonarSubmission.objects.filter(run__project=run.project, status__in=ACTIVE)
    if not owner:
        return active.exists()
    # A different approved branch has a distinct Sonar project. Queue it now.
    # Lease still serializes execution per Devard project. Never load manifests
    # for every other queued branch just to check admission.
    for job in active.select_related("run__snapshot").only(
        "request_key",
        "requested_by_id",
        "ci_evidence",
        "run__created_by_id",
        "run__snapshot__origin",
    ):
        if not _is_owner_submission(job) or (
            job.run.snapshot.origin.get("ref") == run.snapshot.origin["ref"]
        ):
            return True
    return False


def _queue_submission(run, actor, key, digest, *, owner=False):
    """The caller holds the project row lock through admission and audit."""
    reap(run.project)
    if _busy(run, owner=owner):
        return None
    job = SonarSubmission.objects.create(
        run=run, requested_by=actor, request_key=key, binding_hash=digest
    )
    AuditEvent.objects.create(
        project=run.project, actor=actor, action="sonar.requested", resource_id=job.id
    )
    return job


def schedule_for_owner(run) -> str:
    """Request the manual Sonar stage inside the locked owner-run transaction."""
    actor = get_user_model().objects.get(pk=run.created_by_id)
    require_all_static(actor, run.project)
    key = _owner_key(run.id)
    if _previous_submission(run, actor, key):
        return "scheduled"
    if run.snapshot.origin.get("kind") != "gitlab":
        return "gitlab_required"
    try:
        cfg = effective_binding(run)
    except Unavailable:
        return "not_configured"
    if not cfg or not isinstance(cfg.get("submission"), dict) or not cfg["submission"]:
        return "not_configured"
    if not any(supported(row["path"]) for row in run.snapshot.manifest):
        return "not_applicable"
    target = _owner_target(run, cfg)
    if not target:
        return "ref_mismatch"
    job = _queue_submission(run, actor, key, target.digest, owner=True)
    return "scheduled" if job else "busy"


class Submissions(APIView):
    def run(self, user, id):
        run = (
            ScanRun.objects.select_related("project", "snapshot")
            .filter(id=id, project__in=accessible_projects(user))
            .first()
        )
        if run is None:
            raise Http404
        authorize(user, run.project_id, "run:read")
        return run

    def get(self, request, id):
        run = self.run(request.user, id)
        reap(run.project)
        return Response(
            {
                "available": bool(options(run))
                and any(supported(row["path"]) for row in run.snapshot.manifest),
                "can_start": allowed(request.user, run.project),
                "results": [
                    data(j)
                    for j in SonarSubmission.objects.filter(run=run).order_by("-created_at")[:10]
                ],
            }
        )

    @transaction.atomic
    def post(self, request, id):
        if request.data:
            raise serializers.ValidationError("No fields accepted")
        try:
            key = uuid.UUID(request.headers.get("Idempotency-Key", ""))
        except ValueError:
            raise serializers.ValidationError("UUID Idempotency-Key required") from None
        run = self.run(request.user, id)
        Project.objects.select_for_update(no_key=True).get(pk=run.project_id)
        for p in ("source:read", "scan:run:static"):
            authorize(request.user, run.project_id, p)
        previous = _previous_submission(run, request.user, key)
        if previous:
            return Response(data(previous))
        opts = options(run)
        if not opts:
            raise Conflict("Source or operator binding does not allow SonarScanner")
        if not any(supported(row["path"]) for row in run.snapshot.manifest):
            raise serializers.ValidationError("No supported SonarScanner source in snapshot")
        job = _queue_submission(run, request.user, key, fingerprint(opts))
        if job is None:
            raise Conflict("Another SonarScanner submission is active")
        return Response(data(job), status=201)


class Cancel(APIView):
    @transaction.atomic
    def post(self, request, id, job_id):
        run = Submissions().run(request.user, id)
        Project.objects.select_for_update(no_key=True).get(pk=run.project_id)
        authorize(request.user, run.project_id, "scan:run:static")
        job = SonarSubmission.objects.filter(id=job_id, run=run).first()
        if not job:
            raise Http404
        if job.status in ACTIVE:
            finish(job, "cancelled")
            AuditEvent.objects.create(
                project=run.project,
                actor=request.user,
                action="sonar.cancelled",
                resource_id=job.id,
            )
        return Response(data(job))


class Internal(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    @transaction.atomic
    def dispatch(self, *args, **kwargs):
        return super().dispatch(*args, **kwargs)

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            raise AuthenticationFailed()
        self.runner = authenticate(header[7:], lock=True)
        if "sonar" not in self.runner.scanners:
            raise AuthenticationFailed()
        if "job_id" not in kwargs:
            return
        job = (
            SonarSubmission.objects.select_related("run__project", "run__snapshot", "requested_by")
            .filter(id=kwargs["job_id"], runner=self.runner, run__project_id__in=runner_pools.worker_projects(self.runner))
            .first()
        )
        lease = request.headers.get("X-Sonar-Lease", "")
        if (
            not job
            or len(lease) != 43
            or job.runner_revision != self.runner.revision
            or not secrets.compare_digest(
                job.lease_hash, hashlib.sha256(lease.encode()).hexdigest()
            )
            or not allowed(job.requested_by, job.run.project)
            or not bound_options(job)
            or not job.deadline
            or job.deadline <= timezone.now()
            or job.status != "running"
        ):
            raise AuthenticationFailed("Submission expired or revoked")
        self.job = job


class Lease(Internal):
    def post(self, request):
        if request.data:
            raise serializers.ValidationError("No fields accepted")
        runner_pools.touch(self.runner)
        if not runner_pools.available(self.runner):
            return Response(status=204)
        for project_id in runner_pools.worker_projects(self.runner):
            reap(project_id)
        running_projects = SonarSubmission.objects.filter(status="running").values_list("run__project_id", flat=True)
        job = (
            SonarSubmission.objects.select_for_update(skip_locked=True, of=("self",)).select_related("run__project", "run__snapshot", "requested_by")
            .filter(run__project_id__in=runner_pools.worker_projects(self.runner), status="queued")
            .exclude(run__project_id__in=running_projects)
            .order_by("created_at")
            .first()
        )
        if not job:
            return Response(status=204)
        from .models import Project
        if not Project.objects.select_for_update(skip_locked=True, no_key=True).filter(pk=job.run.project_id).exists():
            return Response(status=204)
        if SonarSubmission.objects.filter(run__project_id=job.run.project_id, status="running").exists():
            return Response(status=204)
        opts = bound_options(job)
        if not opts or not allowed(job.requested_by, job.run.project):
            finish(job, "rejected")
            return Response(status=204)
        secret = secrets.token_urlsafe(32)
        job.lease_hash = hashlib.sha256(secret.encode()).hexdigest()
        job.status = "running"
        job.runner = self.runner
        job.runner_revision = self.runner.revision
        job.deadline = timezone.now() + timedelta(minutes=10)
        job.save()
        response = Response({**opts, "id": str(job.id), "lease": secret, "deadline": job.deadline})
        response["Cache-Control"] = "no-store"
        return response


class Input(Internal):
    def get(self, request, job_id):
        stream = store().open(self.job.run.snapshot.object_key, MAX_SOURCE)
        response = FileResponse(stream, filename="source.zip", as_attachment=True)
        response["Cache-Control"] = "no-store"
        return response


class State(Internal):
    def get(self, request, job_id):
        return Response({"status": self.job.status})


class Complete(Internal):
    def post(self, request, job_id):
        body = request.data
        if (
            not isinstance(body, dict)
            or set(body) != {"status", "ce_task_id"}
            or body["status"] not in ("submitted", "interrupted")
        ):
            raise serializers.ValidationError("Invalid scanner result")
        task = body["ce_task_id"]
        if body["status"] == "submitted":
            if not isinstance(task, str) or not NAME.fullmatch(task):
                raise serializers.ValidationError("Invalid CE task ID")
        elif task is not None:
            raise serializers.ValidationError("Unexpected task ID")
        self.job.ce_task_id = task or ""
        finish(self.job, body["status"])
        AuditEvent.objects.create(
            project=self.job.run.project,
            actor=self.runner.created_by,
            action="sonar." + body["status"],
            resource_id=self.job.id,
        )
        return Response(data(self.job))
