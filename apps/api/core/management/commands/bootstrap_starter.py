"""Create the installer's first real project and a restricted local runner identity."""

import hashlib
import json
import secrets
import uuid
from pathlib import Path

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from core.models import AuditEvent, Membership, Organization, OrganizationMembership, Project
from core.runner_models import RunnerIdentity
from infra.production.configure import private
from infra.production.starter_profiles import IMAGES


class Command(BaseCommand):
    def add_arguments(self, parser):
        parser.add_argument("--check", action="store_true")

    def handle(self, *args, **options):
        directory = Path("/starter")
        saved = directory / "installation.json"
        if options.get("check"):
            data = json.loads(saved.read_text())
            expected = [data[k] for k in ("runner", "dast_runner", "sonar_runner") if k in data]
            rows = list(RunnerIdentity.objects.filter(id__in=expected))
            from core.runner_identities import admission_state, identity_current, usable

            started = int((directory / "started-at").read_text())
            if len(rows) != len(expected) or any(
                not (
                    usable(row)
                    or (
                        str(row.id) == data.get("dast_runner")
                        and identity_current(row)
                        and admission_state(row) in {"pending", "rejected"}
                    )
                )
                or row.paused
                or row.last_seen_at is None
                or row.last_seen_at.timestamp() < started
                for row in rows
            ):
                raise CommandError("Waiting for the starter runner heartbeat")
            self.stdout.write("Starter runner heartbeat verified")
            return
        if not saved.exists():
            private(
                saved,
                {
                    "organization": str(uuid.uuid4()),
                    "project": str(uuid.uuid4()),
                    "runner": str(uuid.uuid4()),
                    "token": "asoc_runner_" + secrets.token_urlsafe(32),
                },
            )
        data = json.loads(saved.read_text())
        dast_profiles = directory / "dast-profiles.json"
        if dast_profiles.exists() and "dast_runner" not in data:
            data.update(
                dast_runner=str(uuid.uuid4()), dast_token="asoc_runner_" + secrets.token_urlsafe(32)
            )
            private(saved, data)
        if "sonar_runner" not in data:
            data.update(
                sonar_runner=str(uuid.uuid4()),
                sonar_token="asoc_runner_" + secrets.token_urlsafe(32),
            )
            private(saved, data)
        admin_name = json.loads(Path("/runtime/admin.json").read_text())["username"]
        actor = get_user_model().objects.get(username=admin_name, is_superuser=True, is_active=True)
        with transaction.atomic():
            organization, org_created = Organization.objects.get_or_create(
                id=data["organization"], defaults={"name": "My organization"}
            )
            if org_created:
                OrganizationMembership.objects.create(
                    organization=organization, user=actor, role="owner"
                )
            project, created = Project.objects.get_or_create(
                id=data["project"],
                defaults={"organization": organization, "name": "My first project"},
            )
            if created:
                Membership.objects.create(project=project, user=actor, role="owner")
            digest = hashlib.sha256(data["token"].encode()).hexdigest()
            row, enrolled = RunnerIdentity.objects.get_or_create(
                id=data["runner"],
                defaults={
                    "project": project,
                    "created_by": actor,
                    "name": "Built-in static runner",
                    "token_sha256": digest,
                    "scanners": sorted([*IMAGES, "codeql"]),
                    "admission": "approved",
                    "admitted_by": actor,
                    "admitted_at": timezone.now(),
                    "admission_reason": "Explicit single-host installation by the system administrator",
                },
            )
            if (
                row.revoked_at
                or row.paused
                or row.admission != "approved"
                or row.token_sha256 != digest
                or row.project_id != project.id
            ):
                raise CommandError(
                    "Starter runner was revoked or changed; operator action required"
                )
            if not enrolled and set(row.scanners) != {*IMAGES, "codeql"}:
                row.scanners = sorted([*IMAGES, "codeql"])
                row.save(update_fields=["scanners"])
                AuditEvent.objects.create(
                    project=project,
                    actor=actor,
                    action="runner.starter_scanners_updated",
                    resource_id=row.id,
                )
            if enrolled:
                AuditEvent.objects.create(
                    project=project,
                    actor=actor,
                    action="runner.starter_bootstrapped",
                    resource_id=row.id,
                )
        private(
            directory / "identities.json",
            {
                "APPSEC_RUNNER_IDENTITIES_JSON": json.dumps(
                    [{"id": str(row.id), "token": data["token"], "scanners": row.scanners}]
                )
            },
        )
        sonar, enrolled = RunnerIdentity.objects.get_or_create(
            id=data["sonar_runner"],
            defaults={
                "project": project,
                "created_by": actor,
                "name": "Built-in Sonar runner",
                "scanners": ["sonar"],
                "token_sha256": hashlib.sha256(data["sonar_token"].encode()).hexdigest(),
                "admission": "approved",
                "admitted_by": actor,
                "admitted_at": timezone.now(),
                "admission_reason": "Explicit single-host installation",
            },
        )
        if (
            sonar.revoked_at
            or sonar.paused
            or sonar.admission != "approved"
            or sonar.project_id != project.id
            or sonar.token_sha256 != hashlib.sha256(data["sonar_token"].encode()).hexdigest()
        ):
            raise CommandError("Sonar runner was revoked or changed; operator action required")
        private(
            directory / "sonar-identity.json",
            {
                "project": str(project.id),
                "organization": str(organization.id),
                "token": data["sonar_token"],
            },
        )
        if enrolled:
            AuditEvent.objects.create(
                project=project,
                actor=actor,
                action="runner.starter_sonar_bootstrapped",
                resource_id=sonar.id,
            )
        if dast_profiles.exists():
            dast, enrolled = RunnerIdentity.objects.get_or_create(
                id=data["dast_runner"],
                defaults={
                    "project": project,
                    "created_by": actor,
                    "name": "Built-in DAST runner",
                    "scanners": ["nuclei", "zap", "nikto"],
                    "token_sha256": hashlib.sha256(data["dast_token"].encode()).hexdigest(),
                    "admission": "pending",
                },
            )
            if (
                dast.revoked_at
                or dast.paused
                or dast.admission not in {"approved", "pending", "rejected"}
                or dast.project_id != project.id
                or dast.token_sha256 != hashlib.sha256(data["dast_token"].encode()).hexdigest()
            ):
                raise CommandError("DAST runner was revoked or changed; operator action required")
            private(
                directory / "dast-identity.json",
                {"id": str(dast.id), "token": data["dast_token"], "scanners": dast.scanners},
            )
            from django.conf import settings

            path = settings.DAST_CONFIG_PATH
            config = json.loads(path.read_text()) if path.exists() else {"networks": {}}
            reference = "starter-tools-" + str(project.id)
            prepared = json.loads(dast_profiles.read_text())
            config["networks"][reference] = {"project_id": str(project.id), **prepared, "auth": {}}
            private(path, config)
            if enrolled:
                AuditEvent.objects.create(
                    project=project,
                    actor=actor,
                    action="runner.starter_dast_bootstrapped",
                    resource_id=dast.id,
                )
        self.stdout.write("First project and project-scoped starter runner verified")
