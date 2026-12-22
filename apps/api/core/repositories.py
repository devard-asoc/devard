"""Project-scoped GitLab connection and durable import API."""

import hashlib
import json

from django.contrib.auth import get_user_model
from django.db import transaction
from django.http import Http404
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework import serializers
from rest_framework.response import Response
from rest_framework.views import APIView

from . import gitlab, gitlab_review
from .authorization import authorize, has_permission, require_all_static
from .gitlab import FetchError, SourceUnavailable, allowed_ref, binding, project, public_bindings
from .models import AuditEvent, Project, RepositoryConnection, SourceImport
from .project_views import StrictInput
from .services import Conflict, check_import_profiles


class ConnectionInput(StrictInput):
    secret_ref = serializers.CharField(max_length=100)


class GitLabAccessInput(StrictInput):
    instance_url = serializers.CharField(max_length=500)
    remote_project_id = serializers.IntegerField(min_value=1)
    token = serializers.CharField(
        min_length=8, max_length=4096, write_only=True, trim_whitespace=False
    )
    approve_instance = serializers.BooleanField(default=False)

    def validate_token(self, value):
        if any(c.isspace() or c == "\x00" for c in value):
            raise serializers.ValidationError(
                "Токен содержит недопустимые пробелы или управляющие символы."
            )
        return value


class CredentialInput(GitLabAccessInput):
    allowed_refs = serializers.ListField(
        child=serializers.CharField(min_length=1, max_length=200), min_length=1, max_length=20
    )


class BranchPreviewInput(GitLabAccessInput):
    page = serializers.IntegerField(min_value=1, default=1)


class BranchQuery(StrictInput):
    page = serializers.IntegerField(min_value=1, default=1)
    revision = serializers.IntegerField(min_value=1, required=False)


class CommitQuery(BranchQuery):
    ref = serializers.CharField(max_length=200, trim_whitespace=False)
    head_sha = serializers.RegexField(r"^[a-f0-9]{40}$", required=False)


STALE_CONNECTION = "Подключение GitLab изменилось. Обновите страницу и выберите ветку заново."


class ImportInput(StrictInput):
    all_static = serializers.BooleanField(required=False)
    historical = serializers.BooleanField(required=False, default=False)
    connection_revision = serializers.IntegerField(min_value=1, required=False)
    ref = serializers.CharField(max_length=200, required=False)
    mr_iid = serializers.IntegerField(min_value=1, max_value=2147483647, required=False)
    mr_ref = serializers.ChoiceField(choices=["head", "merge", "train"], required=False)
    expected_sha = serializers.RegexField(r"^[a-f0-9]{40}$", required=False)

    def validate(self, attrs):
        if attrs.get("all_static") and "ref" not in attrs:
            raise serializers.ValidationError("Для запуска всех сканеров выберите ветку GitLab.")
        if attrs.get("historical") and not {"ref", "expected_sha"}.issubset(attrs):
            raise serializers.ValidationError(
                "Historical analysis requires an allowed branch and exact SHA"
            )
        if "ref" in attrs:
            if "mr_iid" in attrs or "mr_ref" in attrs:
                raise serializers.ValidationError("Choose a branch or a merge request")
        elif not {"mr_iid", "mr_ref", "expected_sha"}.issubset(attrs):
            raise serializers.ValidationError("MR review requires an IID, ref type and exact SHA")
        return attrs


def verified_binding(connection):
    b = binding(connection.project_id, connection.secret_ref)
    if (
        b["instance_id"] != connection.instance_id
        or b["project_id"] != connection.remote_project_id
        or connection.web_url != b["url"] + "/" + connection.repository_path
    ):
        raise FetchError("connection_changed")
    return b


def connection_metadata(c):
    try:
        b = verified_binding(c)
    except FetchError:
        b = None
    return {
        "id": c.id,
        "revision": c.revision,
        "instance_url": c.web_url.removesuffix("/" + c.repository_path),
        "remote_project_id": c.remote_project_id,
        "repository_path": c.repository_path,
        "web_url": c.web_url,
        "default_branch": c.default_branch,
        "languages": c.languages,
        "allowed_refs": b["allowed_refs"] if b else c.allowed_refs,
        "verified_at": c.verified_at,
        "ready": bool(b),
    }


def settings_metadata(actor, p):
    from .gitlab_credentials import approved_origins, can_approve

    manage = has_permission(actor, p, "repository:edit") and has_permission(
        actor, p, "credential:write"
    )
    c = RepositoryConnection.objects.filter(project=p).first()
    try:
        choices = public_bindings(p.id) if manage else []
    except FetchError:
        choices = []
    try:
        origins = approved_origins(p) if manage else []
    except FetchError:
        origins = []
    return {
        "connection": connection_metadata(c) if c else None,
        "bindings": choices,
        "can_manage": manage,
        "can_approve_instance": manage and can_approve(actor, p),
        "approved_instances": origins,
    }


def import_metadata(row):
    return {
        "id": row.id,
        "project_id": row.project_id,
        "ref": row.ref,
        "status": row.status,
        "commit_sha": row.commit_sha or None,
        "diagnostic_code": row.diagnostic_code,
        "run_id": row.run_id,
        "created_at": row.created_at,
        "finished_at": row.finished_at,
    }


class Repository(APIView):
    def get(self, request, id):
        p = authorize(request.user, id)
        return Response(settings_metadata(request.user, p))

    def post(self, request, id):
        p = authorize(request.user, id, "repository:edit")
        authorize(request.user, id, "credential:write")
        data = ConnectionInput(data=request.data)
        data.is_valid(raise_exception=True)
        try:
            b = binding(p.id, data.validated_data["secret_ref"])
            remote = project(b)
        except FetchError:
            raise SourceUnavailable() from None
        with transaction.atomic():
            Project.objects.select_for_update().get(id=p.id)
            authorize(request.user, id, "repository:edit")
            authorize(request.user, id, "credential:write")
            previous = RepositoryConnection.objects.filter(project=p).first()
            changed = previous is not None and any(
                getattr(previous, field) != value
                for field, value in {
                    "secret_ref": b["secret_ref"],
                    "instance_id": b["instance_id"],
                    "remote_project_id": b["project_id"],
                    "repository_path": remote["repository_path"],
                    "web_url": remote["web_url"],
                    "allowed_refs": b["allowed_refs"],
                }.items()
            )
            c, _ = RepositoryConnection.objects.update_or_create(
                project=p,
                defaults={
                    "secret_ref": b["secret_ref"],
                    "instance_id": b["instance_id"],
                    "remote_project_id": b["project_id"],
                    **remote,
                    "allowed_refs": b["allowed_refs"],
                    "verified_at": timezone.now(),
                    "revision": previous.revision + int(changed) if previous else 1,
                },
            )
            AuditEvent.objects.create(
                project=p, actor=request.user, action="repository.connected", resource_id=c.id
            )
        return Response(settings_metadata(request.user, p))


class Credentials(APIView):
    def post(self, request, id):
        from .gitlab_credentials import provision

        p = authorize(request.user, id, "repository:edit")
        authorize(request.user, id, "credential:write")
        payload = CredentialInput(data=request.data)
        payload.is_valid(raise_exception=True)
        try:
            provision(request.user, p, **payload.validated_data)
        except FetchError:
            raise serializers.ValidationError(
                "Настройки GitLab недоступны. Обратитесь к администратору сервера."
            ) from None
        return Response(settings_metadata(request.user, p))


class RepositoryChoices(APIView):
    """Authorize before and after retrieving metadata from the current connection."""

    query_class = BranchQuery

    def current_actor(self, request):
        return get_object_or_404(get_user_model(), pk=request.user.pk, is_active=True)

    def get(self, request, id):
        authorize(request.user, id, "source:read")
        authorize(request.user, id, "scan:run:static")
        query = self.query_class(data=request.query_params)
        query.is_valid(raise_exception=True)
        revision = query.validated_data.pop("revision", None)
        connection = RepositoryConnection.objects.filter(project_id=id).first()
        if not connection or (revision is not None and revision != connection.revision):
            raise Conflict(STALE_CONNECTION)
        try:
            b = verified_binding(connection)
            result = self.choices(b, **query.validated_data)
            # A grant or its scope may have changed during the remote request.
            actor = self.current_actor(request)
            authorize(actor, id, "source:read")
            authorize(actor, id, "scan:run:static")
            current = RepositoryConnection.objects.filter(
                pk=connection.pk, project_id=id, revision=connection.revision
            ).first()
            if current is None or verified_binding(current) != b:
                raise Conflict(STALE_CONNECTION)
        except FetchError as exc:
            if exc.code in {"connection_changed", "binding_unavailable"}:
                raise Conflict(STALE_CONNECTION) from None
            if exc.code in {"ref_not_found", "ref_moved"}:
                raise Conflict(
                    "Ветка изменилась или удалена. Обновите список и повторите выбор."
                ) from None
            if exc.code == "ref_not_allowed":
                raise serializers.ValidationError(
                    "Ветка не разрешена для этого подключения."
                ) from None
            if exc.code == "remote_access_denied":
                raise serializers.ValidationError(
                    "GitLab отказал в доступе. Проверьте права подключения."
                ) from None
            raise SourceUnavailable() from None
        return Response(result, headers={"Cache-Control": "private, no-store"})


class RepositoryCommits(RepositoryChoices):
    query_class = CommitQuery

    def choices(self, b, **params):
        return gitlab.commit_choices(b, **params)


class RepositoryBranches(RepositoryChoices):
    def choices(self, b, page):
        return gitlab.branch_choices(b, page)

    def post(self, request, id):
        from .gitlab_credentials import checked_origin

        p = authorize(request.user, id, "repository:edit")
        authorize(request.user, id, "credential:write")
        data = BranchPreviewInput(data=request.data)
        data.is_valid(raise_exception=True)
        values = data.validated_data
        try:
            url = checked_origin(
                request.user, p, values["instance_url"], values["approve_instance"]
            )
            candidate = {
                "url": url,
                "project_id": values["remote_project_id"],
                "token": values["token"],
            }
            result = gitlab.branch_choices(candidate, values["page"])
            actor = self.current_actor(request)
            current = authorize(actor, id, "repository:edit")
            authorize(actor, id, "credential:write")
            checked_origin(actor, current, url, values["approve_instance"])
        except FetchError:
            raise serializers.ValidationError(
                "Не удалось загрузить ветки. Проверьте адрес GitLab, Project ID и права токена. "
                "Подключение не сохранено."
            ) from None
        return Response(result, headers={"Cache-Control": "private, no-store"})


def check_import_branch(project_id, data):
    """Reject stale selections before queueing, without holding a project lock over HTTP."""
    connection = RepositoryConnection.objects.filter(project_id=project_id).first()
    if connection is None:
        raise serializers.ValidationError("Сначала подключите GitLab-репозиторий.")
    if data.get("connection_revision", connection.revision) != connection.revision:
        raise Conflict(STALE_CONNECTION)
    try:
        b = verified_binding(connection)
        missing = None
        try:
            gitlab.resolve(b, data["ref"])
        except FetchError as exc:
            if exc.code != "ref_not_found":
                raise
            empty_repo, _ = gitlab.repository_state(b)
            missing = "repository_empty" if empty_repo is True else "ref_not_found"
        return (connection.pk, connection.revision, b), missing
    except FetchError as exc:
        if exc.code == "ref_not_allowed":
            raise serializers.ValidationError("Ветка не разрешена для этого подключения.") from None
        if exc.code == "remote_access_denied":
            raise serializers.ValidationError("GitLab отказал в доступе к репозиторию.") from None
        raise SourceUnavailable() from None


class Imports(APIView):
    def get(self, request, id):
        authorize(request.user, id, "run:read")
        return Response(
            {
                "results": [
                    import_metadata(row)
                    for row in SourceImport.objects.filter(project_id=id).order_by("-created_at")[
                        :20
                    ]
                ]
            }
        )

    def post(self, request, id):
        project = authorize(request.user, id, "scan:run:static")
        data = ImportInput(data=request.data)
        data.is_valid(raise_exception=True)
        if data.validated_data.get("all_static"):
            require_all_static(request.user, project)
        key = request.headers.get("Idempotency-Key", "")
        if not key or len(key) > 128:
            raise serializers.ValidationError("Idempotency-Key required; maximum 128 characters")
        payload_hash = hashlib.sha256(
            json.dumps(data.validated_data, sort_keys=True).encode()
        ).hexdigest()
        checked = missing = None
        # Retried requests must still return their original record if GitLab is offline.
        if (
            "ref" in data.validated_data
            and not SourceImport.objects.filter(project_id=id, idempotency_key=key).exists()
        ):
            checked, missing = check_import_branch(id, data.validated_data)
        with transaction.atomic():
            p = Project.objects.select_for_update().get(id=id)
            actor = get_object_or_404(get_user_model(), pk=request.user.pk, is_active=True)
            authorize(actor, id, "scan:run:static")
            if data.validated_data.get("all_static"):
                require_all_static(actor, p)
            previous = SourceImport.objects.filter(project=p, idempotency_key=key).first()
            if previous:
                current_revision = (
                    RepositoryConnection.objects.filter(project=p)
                    .values_list("revision", flat=True)
                    .first()
                )
                if (
                    previous.created_by_id != request.user.id
                    or previous.request_sha256 != payload_hash
                    or previous.connection_revision != current_revision
                ):
                    raise Conflict()
                return Response(import_metadata(previous), status=202)
            c = RepositoryConnection.objects.filter(project=p).first()
            if c is None:
                raise serializers.ValidationError("Сначала подключите GitLab-репозиторий.")
            try:
                b = verified_binding(c)
                payload = dict(data.validated_data)
                if payload.pop("connection_revision", c.revision) != c.revision:
                    raise Conflict(STALE_CONNECTION)
                if "ref" in payload and checked != (c.pk, c.revision, b):
                    raise Conflict(STALE_CONNECTION)
                if missing:
                    detail = (
                        "Репозиторий пуст. После первого коммита обновите список веток."
                        if missing == "repository_empty"
                        else "GitLab не нашёл выбранную ветку. Обновите список веток."
                    )
                    raise Conflict({"detail": detail, "code": missing})
                if "mr_iid" in payload:
                    review = gitlab_review.capture(b, payload.pop("mr_iid"), payload.pop("mr_ref"))
                    if review["analyzed_sha"] != payload["expected_sha"]:
                        raise Conflict("GitLab reports a different SHA for this merge request")
                    payload.update(ref=review["ref"], review_context=review)
                if not allowed_ref(payload["ref"], b["allowed_refs"]):
                    raise serializers.ValidationError(
                        "Ветка не входит в разрешённый scope подключения."
                    )
            except FetchError as exc:
                if exc.code in {
                    "ref_not_allowed",
                    "mr_context_changed",
                    "mr_target_unverified",
                    "mr_pipeline_unverified",
                }:
                    raise serializers.ValidationError(exc.code) from None
                raise SourceUnavailable() from None
            # Preserve idempotent replay and branch errors even when a profile has expired.
            check_import_profiles(id)
            row = SourceImport.objects.create(
                project=p,
                connection=c,
                connection_revision=c.revision,
                created_by=request.user,
                idempotency_key=key,
                request_sha256=payload_hash,
                **payload,
            )
            AuditEvent.objects.create(
                project=p, actor=request.user, action="source_import.created", resource_id=row.id
            )
        return Response(import_metadata(row), status=202)


class CancelImport(APIView):
    def post(self, request, id):
        if request.data:
            raise serializers.ValidationError("No fields accepted")
        with transaction.atomic():
            row = SourceImport.objects.select_for_update().filter(id=id).first()
            if row is None:
                raise Http404
            authorize(request.user, row.project_id, "scan:run:static")
            if row.status not in {"completed", "failed", "cancelled"}:
                row.status = "cancelled"
                row.diagnostic_code = "cancelled_by_user"
                row.finished_at = timezone.now()
                row.save(update_fields=["status", "diagnostic_code", "finished_at"])
                AuditEvent.objects.create(
                    project=row.project,
                    actor=request.user,
                    action="source_import.cancelled",
                    resource_id=row.id,
                )
            return Response(import_metadata(row))
