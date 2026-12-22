"""Trivy dependency/provenance admission. Fixture states are not engine evidence."""

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from core import execution
from core.models import Finding, Observation
from core.profile import ProfileUnavailable, inventory_profile
from django.db import transaction

from scanners.adapters.trivy.runtime import envelope
from tests.integration.test_execution import job as job
from tests.integration.test_sbom import parent_bom
from tests.unit.test_trivy import fixture

pytestmark = pytest.mark.django_db


def prepare(job):
    run, _, _, _ = job
    parent, child, sbom = parent_bom(run)
    profile, _, doc, sbom_bytes, sha = fixture()
    profile.update(
        image="test/trivy@sha256:" + "d" * 64,
        platform="linux/arm64",
        rules_sha256="e" * 64,
        parser_version="trivy-sbom-json-v2",
    )
    sbom.artifact.sha256 = sha
    sbom.artifact.save(update_fields=["sha256"])
    component = sbom.components.get()
    component.ref = doc["Results"][0]["Packages"][0]["Identifier"]["BOMRef"]
    component.save(update_fields=["ref"])
    child.scanner = "trivy"
    child.profile = profile
    child.save(update_fields=["scanner", "profile"])
    with transaction.atomic():
        execution.aggregate_run(type(run).objects.select_for_update().get(id=run.id))
    leased = execution.lease("test-trivy-worker", ["trivy"])
    assert leased is not None
    return run, child, sbom, profile, doc, sbom_bytes, leased


def test_trivy_ingestion_binds_accepted_sbom_and_saves_sca_provenance(job):
    run, child, sbom, profile, doc, sbom_bytes, leased = prepare(job)
    raw = envelope(json.dumps(doc).encode(), sbom_bytes, profile)
    execution.store_report(leased["attempt_id"], raw)
    execution.finalize(leased["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    child.refresh_from_db()
    assert (child.status, child.coverage) == ("succeeded", "complete")
    finding = Finding.objects.get()
    observation = Observation.objects.get()
    assert finding.fingerprint_version == "sca-component-v1" and finding.rule_id == "CVE-2021-23337"
    assert (
        observation.provenance["scanner"] == "trivy"
        and observation.provenance["database_sha256"] == profile["database_sha256"]
    )
    assert observation.provenance["sbom_artifact_sha256"] == sbom.artifact.sha256
    assert observation.location["component_ref"] == sbom.components.get().ref
    assert observation.location["start_line"] is None


def test_unresolved_package_never_promotes_inventory_coverage(job):
    run, child, sbom, profile, doc, sbom_bytes, leased = prepare(job)
    sbom.components.create(
        ref="two", name="example", purl="pkg:maven/org.example/example", version="UNKNOWN",
    )
    sbom.component_count = 2
    sbom.coverage = "partial"
    sbom.save(update_fields=["component_count", "coverage"])
    doc["Results"][0]["Packages"].append(
        {
            "Identifier": {"BOMRef": "two", "PURL": "pkg:maven/org.example/example"},
            "Name": "org.example:example",
        }
    )
    raw = envelope(json.dumps(doc).encode(), sbom_bytes, profile)
    execution.store_report(leased["attempt_id"], raw)
    execution.finalize(leased["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    child.refresh_from_db()
    assert (child.status, child.coverage) == ("succeeded", "partial")
    assert Observation.objects.get().provenance["parser_version"] == "trivy-sbom-json-v2"


def test_wrong_sbom_envelope_cannot_be_successful_clean(job):
    run, child, sbom, profile, doc, sbom_bytes, leased = prepare(job)
    raw = envelope(json.dumps(doc).encode(), b"foreign SBOM bytes", profile)
    execution.store_report(leased["attempt_id"], raw)
    execution.finalize(leased["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    child.refresh_from_db()
    assert child.status != "succeeded" and child.coverage == "error"
    assert not Finding.objects.exists()


def test_trivy_profile_requires_official_pinned_fresh_database(settings, tmp_path):
    profile, _, _, _, _ = fixture()
    profile.update(
        image="docker.io/aquasec/trivy@sha256:" + "a" * 64,
        platform="linux/arm64",
        license_reviewed=True,
        rules_sha256=hashlib.sha256(
            Path("scanners/adapters/trivy/config.yaml").read_bytes()
        ).hexdigest(),
    )
    path = tmp_path / "trivy.json"
    path.write_text(json.dumps(profile))
    settings.TRIVY_PROFILE = str(path)
    assert inventory_profile("trivy")["parser_version"] == "trivy-sbom-json-v2"
    profile["database_built_at"] = (datetime.now(timezone.utc) - timedelta(days=4)).isoformat()
    path.write_text(json.dumps(profile))
    with pytest.raises(ProfileUnavailable, match="72 часов"):
        inventory_profile("trivy")
    profile["database_built_at"] = datetime.now(timezone.utc).isoformat()
    profile["database_source"] = "https://foreign.invalid/metadata"
    path.write_text(json.dumps(profile))
    with pytest.raises(ProfileUnavailable):
        inventory_profile("trivy")


def test_explicit_trivy_scope_without_profile_cannot_degrade_to_four_jobs(job, settings):
    from core.models import ScanRun
    from core.services import create_run
    from rest_framework.exceptions import ValidationError

    original, _, actor, _ = job
    settings.TRIVY_PROJECT_IDS = {str(original.project_id)}
    settings.TRIVY_PROFILE = ""
    before = ScanRun.objects.count()
    with pytest.raises(ValidationError, match="Trivy"):
        create_run(actor, original.project_id, original.snapshot_id, "missing-required-profile")
    assert ScanRun.objects.count() == before
