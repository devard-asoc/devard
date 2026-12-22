"""Render repository composition from saved metadata only, without loading source paths."""

from django.db.models import Case, CharField, F, JSONField, OuterRef, Subquery, When
from django.db.models.fields.json import KT
from django.db.models.functions import Cast

from .models import RepositoryConnection, SourceSnapshot


def with_languages(projects):
    """Keep the latest measurement scoped to the current repository, even after a rebind."""
    snapshots = SourceSnapshot.objects.filter(project_id=OuterRef("pk")).order_by(
        "-created_at", "-pk"
    )
    uploads = snapshots.filter(origin={})
    linked = snapshots.annotate(
        remote_url=KT("origin__web_url"), remote_id=KT("origin__remote_project_id")
    ).filter(
        origin__kind="gitlab",
        remote_url=OuterRef("repositoryconnection__web_url"),
        remote_id=Cast(OuterRef("repositoryconnection__remote_project_id"), CharField()),
    )
    return projects.annotate(
        provider_empty=F("repositoryconnection__repository_empty"),
        provider_languages=F("repositoryconnection__languages"),
        provider_percentages=F("repositoryconnection__language_percentages"),
        snapshot_percentages=Case(
            When(
                repositoryconnection__isnull=True,
                then=Subquery(uploads.values("language_percentages")[:1]),
            ),
            When(
                repositoryconnection__language_percentages={},
                then=Subquery(linked.values("language_percentages")[:1]),
            ),
            output_field=JSONField(),
        ),
    )


def language_metadata(project):
    # An empty language list alone can also mean missing statistics.
    empty = project.provider_empty is True and not project.provider_languages
    percentages = (
        project.provider_percentages or ({} if empty else project.snapshot_percentages) or {}
    )
    if project.provider_percentages:
        source = "gitlab"
    elif percentages:
        source = "snapshot"
    else:
        source = "gitlab" if project.provider_languages else "none"
    return {
        "language_source": source,
        "repository_empty": empty,
        "language_percentages": percentages,
        "repository_languages": sorted(percentages)
        if percentages
        else project.provider_languages or [],
    }


def save_languages(connection, metadata):
    """Update a display cache only if the same binding and cached values are still current."""
    if "languages" not in metadata or "language_percentages" not in metadata:
        return False
    return bool(
        RepositoryConnection.objects.filter(
            pk=connection.pk,
            revision=connection.revision,
            repository_empty=connection.repository_empty,
            languages=connection.languages,
            language_percentages=connection.language_percentages,
        ).update(
            repository_empty=metadata.get("repository_empty"),
            languages=metadata["languages"],
            language_percentages=metadata["language_percentages"],
        )
    )
