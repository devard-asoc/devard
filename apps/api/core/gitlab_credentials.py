"""UI credential provisioning into private backing; organizational origin approval stays explicit."""

import copy
import fcntl
import hashlib
import json
import os
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from django.conf import settings
from django.db import transaction
from django.utils import timezone
from rest_framework.exceptions import PermissionDenied, ValidationError

from .authorization import authorize, is_system_admin
from .gitlab import FetchError, config
from .gitlab import project as remote_project
from .models import AuditEvent, OrganizationMembership, Project, RepositoryConnection


def can_approve(actor, p):
    if is_system_admin(actor):
        return True
    return (
        actor.is_active
        and OrganizationMembership.objects.filter(
            user=actor, organization_id=p.organization_id, role="owner"
        ).exists()
    )


def approved_origins(p, data=None):
    data = config() if data is None else data
    return sorted(
        {
            i["url"]
            for i in data["instances"].values()
            if i.get("organization_id") in (None, str(p.organization_id))
        }
    )


def origin(value):
    url = value.rstrip("/")
    try:
        u = urlsplit(url)
        _ = u.port
    except ValueError:
        raise ValidationError({"instance_url": "Некорректный адрес или порт GitLab."}) from None
    local = settings.GITLAB_LOCAL_HTTP and u.scheme == "http" and u.hostname in {"127.0.0.1", "::1"}
    if (
        (u.scheme != "https" and not local)
        or not u.hostname
        or u.username
        or u.password
        or u.path
        or u.query
        or u.fragment
        or any(c.isspace() for c in url)
    ):
        raise ValidationError(
            {
                "instance_url": "Укажите HTTPS-адрес GitLab без пути репозитория, логина и параметров."
            }
        )
    return url


def check_origin(actor, p, url, approve, data):
    if url not in approved_origins(p, data) and not (approve and can_approve(actor, p)):
        raise PermissionDenied(
            "Новый сервер GitLab должен разрешить Owner организации. Отметьте разрешение адреса или выберите уже утверждённый сервер."
        )


def write(data):
    payload = json.dumps(data, separators=(",", ":")).encode()
    if len(payload) > 1024 * 1024:
        raise ValidationError("Достигнут лимит хранилища подключений. Обратитесь к администратору.")
    path = Path(settings.GITLAB_CONFIG_PATH)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".gitlab-write-")
    try:
        with os.fdopen(fd, "wb") as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(payload)
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def checked_origin(actor, p, instance_url, approve_instance=False):
    url = origin(instance_url)
    check_origin(actor, p, url, approve_instance, config())
    return url


def provision(
    actor, p, instance_url, remote_project_id, token, allowed_refs, approve_instance=False
):
    url = checked_origin(actor, p, instance_url, approve_instance)
    candidate = {"url": url, "project_id": remote_project_id, "token": token}
    try:
        remote = remote_project(candidate)
    except FetchError:
        raise ValidationError(
            "Не удалось проверить GitLab. Проверьте URL, числовой Project ID и токен с read_api/read_repository. Подключение не сохранено."
        ) from None
    return _persist(actor, p, candidate, remote, allowed_refs, approve_instance)


def provision_import(actor, organization, candidate, expected_path, branch, *, apply):
    """Verify discovery before creating a project with only its current default branch."""
    if not is_system_admin(actor):
        raise PermissionDenied("GitLab import requires an active administrator")
    url = candidate["url"]
    if not url.startswith("https://") or origin(url) != url:
        raise ValidationError("Canonical HTTPS origin required")
    remote = remote_project(candidate)
    if remote["repository_path"] != expected_path or remote["default_branch"] != branch:
        raise FetchError("remote_metadata_invalid")
    if apply:
        return _persist(
            actor, None, candidate, remote, [branch], approve_instance=True, create_in=organization
        )


def _persist(actor, p, candidate, remote, allowed_refs, approve_instance, *, create_in=None):
    url, remote_project_id, token = candidate["url"], candidate["project_id"], candidate["token"]
    path = Path(settings.GITLAB_CONFIG_PATH)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_path = path.with_suffix(path.suffix + ".lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    with os.fdopen(fd, "a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        existed = path.exists()
        original = config()
        data = copy.deepcopy(original)
        persisted = False
        try:
            # The file lock must cover the real commit, never just a savepoint.
            with transaction.atomic(durable=True):
                actor.refresh_from_db()
                if create_in is not None:
                    from .project_services import create_project

                    if not is_system_admin(actor):
                        raise PermissionDenied("GitLab import requires an active administrator")
                    name = remote["repository_path"]
                    if len(name) > 200:
                        name = name[:170] + " ... #" + str(remote_project_id)
                    p = create_project(actor, create_in.id, name)
                else:
                    p = Project.objects.select_for_update().get(id=p.id)
                authorize(actor, p.id, "repository:edit")
                authorize(actor, p.id, "credential:write")
                check_origin(actor, p, url, approve_instance, data)
                instance_id = next(
                    (
                        k
                        for k, i in data["instances"].items()
                        if i["url"] == url
                        and i.get("organization_id") in (None, str(p.organization_id))
                    ),
                    None,
                )
                new_instance = instance_id is None
                if new_instance:
                    instance_id = (
                        "ui-"
                        + p.organization_id.hex
                        + "-"
                        + hashlib.sha256(url.encode()).hexdigest()[:12]
                    )
                    data["instances"][instance_id] = {
                        "url": url,
                        "organization_id": str(p.organization_id),
                    }
                reference = "ui-project-" + p.id.hex
                credential_changed = (
                    original["credentials"].get(reference, {}).get("token") != token
                )
                data["credentials"][reference] = {
                    "platform_project_id": str(p.id),
                    "instance_id": instance_id,
                    "project_id": remote_project_id,
                    "token": token,
                    "allowed_refs": allowed_refs,
                }
                previous = RepositoryConnection.objects.filter(project=p).first()
                values = {
                    "secret_ref": reference,
                    "instance_id": instance_id,
                    "remote_project_id": remote_project_id,
                    **remote,
                    "allowed_refs": allowed_refs,
                }
                # A language refresh must not invalidate a credential-bound CI token.
                changed = previous is not None and (
                    credential_changed
                    or any(
                        getattr(previous, k) != v
                        for k, v in values.items()
                        if k not in {"languages", "language_percentages", "repository_empty"}
                    )
                )
                c, _ = RepositoryConnection.objects.update_or_create(
                    project=p,
                    defaults={
                        **values,
                        "verified_at": timezone.now(),
                        "revision": previous.revision + int(changed) if previous else 1,
                    },
                )
                AuditEvent.objects.create(
                    project=p, actor=actor, action="repository.credential_saved", resource_id=c.id
                )
                if new_instance:
                    AuditEvent.objects.create(
                        project=p, actor=actor, action="gitlab.instance_approved", resource_id=c.id
                    )
                # File write is guarded through DB commit; rollback restores just this serialized generation.
                write(data)
                persisted = True
            return c
        except BaseException:
            if persisted:
                if existed:
                    write(original)
                else:
                    path.unlink(missing_ok=True)
            raise
