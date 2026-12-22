"""Source import worker. Credentials never enter scanner profiles or Temporal history."""

import errno
import os
import signal
import subprocess
import sys
import tempfile
import time
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "apps/api"))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
import django  # noqa: E402

django.setup()
from core import codeql_ci, gitlab_review  # noqa: E402
from core.authorization import authorize, can_run_all_static  # noqa: E402
from core.ci import configure_stages, validate_import  # noqa: E402
from core.gitlab import FetchError, allowed_ref, historical_commit, project, resolve  # noqa: E402
from core.integration_http import Unavailable as IntegrationUnavailable  # noqa: E402
from core.models import AuditEvent, Project, SourceImport  # noqa: E402
from core.organization_scans import discover_one  # noqa: E402
from core.profile import ProfileUnavailable  # noqa: E402
from core.project_languages import save_languages  # noqa: E402
from core.repositories import verified_binding  # noqa: E402
from core.services import check_import_profiles, create_run, upload_snapshot  # noqa: E402
from core.storage import store  # noqa: E402
from django.core.files import File  # noqa: E402
from django.db import close_old_connections, transaction  # noqa: E402
from django.db.models import Case, When  # noqa: E402
from django.utils import timezone  # noqa: E402

from services.fetcher.git import export  # noqa: E402

ACTIVE = {"resolving", "fetching", "processing"}


def check(row_id):
    row = SourceImport.objects.only("status", "deadline").get(id=row_id)
    if row.status not in ACTIVE or row.deadline <= timezone.now():
        raise FetchError("import_expired_or_cancelled")


def check_owner_access(row):
    if row.batch_project_id and row.batch_project.batch.organization_id != row.project.organization_id:
        raise FetchError("owner_access_revoked")
    if row.all_static and not can_run_all_static(row.created_by, row.project):
        raise FetchError("owner_access_revoked")


def process_one():
    close_old_connections()
    # Make progress on both queues. A large repository must not delay discovery
    # for all other projects until every one of its archives has been fetched.
    imported = _process_import()
    return discover_one() or imported


def _process_import():
    SourceImport.objects.filter(status__in=ACTIVE, deadline__lt=timezone.now()).update(
        status="failed", diagnostic_code="import_interrupted", finished_at=timezone.now()
    )
    with transaction.atomic():
        row = (
            SourceImport.objects.select_for_update(skip_locked=True)
            .filter(status="queued")
            # Keep interactive imports and CI ahead of bulk work.
            .order_by(Case(When(batch_project=None, then=0), default=1), "created_at", "id")
            .first()
        )
        if row is None:
            return False
        row.status = "resolving"
        row.started_at = timezone.now()
        row.deadline = row.started_at + timedelta(seconds=180)
        row.save(update_fields=["status", "started_at", "deadline"])
    snapshot = None
    failure_stage = "source_resolution_failed"
    try:
        row = SourceImport.objects.select_related("connection", "created_by").get(id=row.id)
        check_owner_access(row)
        authorize(row.created_by, row.project_id, "scan:run:static")
        if row.connection.revision != row.connection_revision:
            raise FetchError("connection_changed")
        b = verified_binding(row.connection)
        ci_sha = validate_import(row)
        check_import_profiles(row.project_id)
        if (ci_sha or row.historical or row.all_static) and codeql_ci.all_private():
            remote = project(b, verify_visibility=True)
        else:
            remote = project(b)
        if remote["repository_path"] != row.connection.repository_path:
            raise FetchError("connection_changed")
        review = row.review_context
        if review:
            mode = row.ref.rsplit("/", 1)[-1]
            if ci_sha or gitlab_review.capture(b, review["iid"], mode) != review:
                raise FetchError("mr_context_changed")
            sha = review["analyzed_sha"]
        else:
            sha = historical_commit(b, row.ref, row.expected_sha) if row.historical else ci_sha or resolve(b, row.ref)
        if row.expected_sha and row.expected_sha != sha:
            raise FetchError("ref_moved")
        check(row.id)
        if row.all_static:
            # Remote branch resolution may have outlived the actor's access.
            row.created_by.refresh_from_db()
            check_owner_access(row)
        SourceImport.objects.filter(id=row.id, status="resolving").update(
            commit_sha=sha, status="fetching"
        )
        failure_stage = "source_export_failed"
        with tempfile.TemporaryDirectory(prefix="appsec-source-") as temp:
            path, tree = export(
                Path(temp),
                b,
                remote["repository_path"],
                sha,
                lambda: check(row.id),
                review_ref=row.ref if review else None,
            )
            failure_stage = "source_revalidation_failed"
            SourceImport.objects.filter(id=row.id, status="fetching").update(status="processing")
            with transaction.atomic():
                locked = SourceImport.objects.select_for_update().get(id=row.id)
                check(row.id)
                Project.objects.select_for_update().get(id=row.project_id)
                current = locked.connection
                fresh = verified_binding(current)
                if current.revision != row.connection_revision or not allowed_ref(
                    row.ref, fresh["allowed_refs"]
                ):
                    raise FetchError("connection_changed")
                if review and gitlab_review.capture(fresh, review["iid"], mode) != review:
                    raise FetchError("mr_context_changed")
                if ci_sha and validate_import(locked) != ci_sha:
                    raise FetchError("ci_context_mismatch")
                if row.historical:
                    historical_commit(fresh, row.ref, sha)
                row.created_by.refresh_from_db()
                check_owner_access(locked)
                authorize(row.created_by, row.project_id, "scan:run:static")
                failure_stage = "snapshot_storage_failed"
                with path.open("rb") as source:
                    snapshot = upload_snapshot(
                        row.created_by, row.project_id, File(source, name="source.zip")
                    )
                snapshot.origin = {
                    "kind": "gitlab",
                    **({"visibility": remote["visibility"]} if "visibility" in remote else {}),
                    "instance_url": b["url"],
                    "remote_project_id": b["project_id"],
                    "repository_path": remote["repository_path"],
                    "web_url": remote["web_url"],
                    "ref": row.ref,
                    "commit_sha": sha,
                    "tree_sha": tree,
                }
                if review:
                    snapshot.origin["merge_request"] = review
                if row.historical:
                    snapshot.origin["historical"] = True
                snapshot.save(update_fields=["origin"])
                save_languages(row.connection, remote)
                check(row.id)
                failure_stage = "run_creation_failed"
                run, _ = create_run(
                    row.created_by, row.project_id, snapshot.id, "source-import-" + str(row.id),
                    ci=bool(ci_sha or row.historical),
                    all_static=locked.all_static,
                )
                if ci_sha:
                    configure_stages(run, locked.cicheck.context)
                locked.run = run
                locked.status = "completed"
                locked.finished_at = timezone.now()
                locked.save(update_fields=["run", "status", "finished_at"])
                AuditEvent.objects.create(
                    project=locked.project,
                    actor=row.created_by,
                    action="source_import.completed",
                    resource_id=locked.id,
                )
    except BaseException as exc:
        if snapshot and not SourceImport.objects.filter(id=row.id, status="completed").exists():
            store().delete(snapshot.object_key)
        code = exc.code if isinstance(exc, FetchError) else failure_stage
        if isinstance(exc, ProfileUnavailable):
            code = exc.diagnostic_code
        elif isinstance(exc, IntegrationUnavailable):
            code = "integration_configuration_unavailable"
        elif isinstance(exc, OSError) and exc.errno in {errno.ENOSPC, errno.EDQUOT}:
            code = "import_storage_full"
        elif isinstance(exc, subprocess.TimeoutExpired):
            code = "fetch_resource_limit"
        SourceImport.objects.filter(id=row.id, status__in=ACTIVE).update(
            status="failed", diagnostic_code=code, finished_at=timezone.now()
        )
        if not isinstance(exc, Exception):
            raise
    finally:
        close_old_connections()
    return True


def stop(*_):
    raise SystemExit(0)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, stop)
    while True:
        try:
            worked = process_one()
        except Exception:
            # Do not serialize request exceptions, Git output, headers or secrets to logs.
            worked = False
            print("Source import worker unavailable; retrying", flush=True)
        time.sleep(0.2 if worked else 2)
