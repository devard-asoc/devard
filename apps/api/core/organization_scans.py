"""Durable, owner-initiated static scans of an organization's GitLab branches."""

import hashlib
import json
import uuid
from datetime import timedelta

from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from . import gitlab
from .authorization import can_run_all_static
from .models import (
    AuditEvent,
    OrganizationMembership,
    OrganizationScanProject,
    Project,
    SourceImport,
)
from .repositories import verified_binding


def owner_membership(user, organization_id):
    return OrganizationMembership.objects.filter(
        user=user, user__is_active=True, organization_id=organization_id, role="owner"
    )


def _binding(item):
    actor = item.batch.created_by
    if (
        item.project.organization_id != item.batch.organization_id
        or not owner_membership(actor, item.batch.organization_id).exists()
    ):
        raise gitlab.FetchError("owner_access_revoked")
    if not can_run_all_static(actor, item.project):
        raise gitlab.FetchError("scan_not_allowed")
    if not item.connection_id:
        raise gitlab.FetchError("no_repository")
    if (
        item.connection.project_id != item.project_id
        or item.connection.revision != item.connection_revision
    ):
        raise gitlab.FetchError("connection_changed")
    return verified_binding(item.connection)


def _import(item, ref):
    payload = {"ref": ref, "connection_revision": item.connection_revision, "all_static": True}
    return SourceImport(
        project_id=item.project_id,
        connection_id=item.connection_id,
        batch_project=item,
        created_by_id=item.batch.created_by_id,
        idempotency_key=str(uuid.uuid4()),
        request_sha256=hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest(),
        **payload,
    )


def _enqueue(item, binding, refs):
    # Offset pagination can repeat a ref when branches change between requests.
    existing = set(item.imports.filter(ref__in=refs).values_list("ref", flat=True))
    if any(not gitlab.allowed_ref(ref, binding["allowed_refs"]) for ref in refs):
        raise gitlab.FetchError("ref_not_allowed")
    rows = [_import(item, ref) for ref in dict.fromkeys(refs) if ref not in existing]
    SourceImport.objects.bulk_create(rows)
    AuditEvent.objects.bulk_create(
        [
            AuditEvent(
                project_id=row.project_id,
                actor_id=row.created_by_id,
                action="source_import.created",
                resource_id=row.id,
            )
            for row in rows
        ]
    )


def _items():
    return OrganizationScanProject.objects.select_related(
        "batch__created_by", "project__group", "connection"
    )


@transaction.atomic
def _save_page(claim, binding, result):
    # A new lease fences a stalled worker. Save the cursor and all imports together.
    current = (
        _items()
        .select_for_update(of=("self",))
        .filter(pk=claim.pk, lease_until=claim.lease_until, status="pending")
        .first()
    )
    if current is None:
        return
    current.project = Project.objects.select_for_update().get(id=current.project_id)
    current.connection.refresh_from_db()
    if _binding(current) != binding:
        raise gitlab.FetchError("connection_changed")
    _enqueue(current, binding, result["branches"])
    following = result["next_page"]
    if following is not None:
        if type(following) is not int or following <= current.page:
            raise gitlab.FetchError("remote_metadata_invalid")
        current.page = following
    elif current.imports.exists():
        current.status = "completed"
        # Report restricted credentials even when the default branch was scanned.
        if "*" not in binding["allowed_refs"]:
            current.diagnostic_code = "restricted_refs"
    else:
        current.status = "skipped"
        current.diagnostic_code = (
            "empty_repository" if result.get("empty") else "no_allowed_branches"
        )
    current.lease_until = None
    current.save(update_fields=["status", "page", "diagnostic_code", "lease_until"])


def discover_one():
    """Lease and enumerate at most one bounded set of pages, then yield to the queue."""
    with transaction.atomic():
        now = timezone.now()
        claim = (
            _items()
            .select_for_update(skip_locked=True, of=("self",))
            .filter(Q(lease_until=None) | Q(lease_until__lte=now), status="pending")
            .order_by("page", "created_at", "id")
            .first()
        )
        if claim is None:
            return False
        claim.lease_until = now + timedelta(minutes=2)
        claim.save(update_fields=["lease_until"])
    try:
        binding = _binding(claim)
        result = gitlab.branch_choices(binding, claim.page)
        _save_page(claim, binding, result)
    except Exception as exc:
        # Do not persist raw transport errors, request URLs or credentials.
        code = exc.code if isinstance(exc, gitlab.FetchError) else "branch_listing_failed"
        skip = code in {"scan_not_allowed", "no_repository"}
        OrganizationScanProject.objects.filter(
            pk=claim.pk, lease_until=claim.lease_until, status="pending"
        ).update(status="skipped" if skip else "failed", diagnostic_code=code, lease_until=None)
    return True
