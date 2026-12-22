"""Populate display metadata for projects that predate language percentages."""

from collections import Counter
from uuid import UUID

from django.core.management.base import BaseCommand, CommandError

from core.gitlab import FetchError, language_metadata, repository_state
from core.models import RepositoryConnection, SourceSnapshot
from core.project_languages import save_languages
from core.repositories import verified_binding
from core.repository_languages import snapshot_percentages


class Command(BaseCommand):
    help = "Refresh language shares from saved manifests and/or GitLab's language statistics."

    def add_arguments(self, parser):
        parser.add_argument("--snapshots", action="store_true", help="Read saved manifests only.")
        parser.add_argument(
            "--gitlab",
            action="store_true",
            help="Read GitLab language counts and confirm empty repositories.",
        )
        parser.add_argument("--project", type=UUID, help="Limit the refresh to one project UUID.")

    def handle(self, *args, **options):
        if not options["snapshots"] and not options["gitlab"]:
            raise CommandError("Select --snapshots, --gitlab, or both.")
        selected = {"project_id": options["project"]} if options["project"] else {}
        counts = Counter()
        if options["snapshots"]:
            snapshots = SourceSnapshot.objects.filter(**selected).only(
                "pk", "manifest", "language_percentages"
            )
            for snapshot in snapshots.iterator(chunk_size=5):
                shares = snapshot_percentages(snapshot.manifest)
                if shares != snapshot.language_percentages:
                    counts["snapshots_updated"] += SourceSnapshot.objects.filter(
                        pk=snapshot.pk, language_percentages=snapshot.language_percentages
                    ).update(language_percentages=shares)
                counts["snapshots_checked"] += 1

        if options["gitlab"]:
            # No transaction or row lock across requests. Keep working metadata on any failure.
            for connection in RepositoryConnection.objects.filter(**selected).iterator():
                try:
                    binding = verified_binding(connection)
                    data = language_metadata(binding)
                    if not data["languages"]:
                        data["repository_empty"], _ = repository_state(binding)
                except FetchError:
                    counts["gitlab_unavailable"] += 1
                    continue
                if not save_languages(connection, data):
                    counts["binding_changed"] += 1
                elif data["language_percentages"]:
                    counts["gitlab_measured"] += 1
                elif data["languages"]:
                    counts["gitlab_names_only"] += 1
                else:
                    counts["gitlab_empty" if data["repository_empty"] else "gitlab_unknown"] += 1
        self.stdout.write(" ".join(f"{key}={counts[key]}" for key in sorted(counts)) or "No data")
