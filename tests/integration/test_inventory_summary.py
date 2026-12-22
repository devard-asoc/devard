import json

import pytest
from core import execution, external_sbom
from core.models import Finding, Observation, SBOMComponent
from rest_framework.test import APIClient

from tests.integration.test_dashboard import validate
from tests.integration.test_execution import job as job
from tests.integration.test_external_sbom import document
from tests.integration.test_sbom import parent_bom
from tests.unit.test_semgrep import report, result

pytestmark = pytest.mark.django_db


def test_inventory_counts_include_rows_outside_first_page_and_overlap(job):
    run, _, _, viewer = job
    _, child, bom = parent_bom(run, coverage="partial")
    SBOMComponent.objects.bulk_create(
        [
            SBOMComponent(sbom=bom, ref=str(i), name="lib", version="1", purl="pkg:npm/lib@1")
            for i in range(100)
        ]
        + [
            SBOMComponent(sbom=bom, ref="a1", name="variable", version="${lib.version}"),
            SBOMComponent(sbom=bom, ref="a2", name="no-purl", version="1"),
            SBOMComponent(sbom=bom, ref="a3", name="unresolved", version="[1,2)", purl="pkg:npm/x"),
            SBOMComponent(sbom=bom, ref="a4", name="missing"),
        ]
    )
    bom.component_count = 105
    bom.save()
    client = APIClient()
    client.force_authenticate(viewer)
    response = client.get(f"/api/v1/scan-runs/{run.id}/sbom")
    validate("SBOMSummary", response)
    assert response.data["unresolved_version_count"] == 3
    assert response.data["missing_purl_count"] == 3
    assert response.data["unresolved_component_count"] == 4
    assert b"lib.version" not in response.content
    components = client.get(f"/api/v1/sboms/{bom.id}/components?name=variable")
    validate("SBOMComponents", components)
    row = components.data["results"][0]
    assert row["version_status"] == "variable" and row["version"] == "${lib.version}"
    assert child.status == "blocked"


@pytest.mark.parametrize(
    "version", ["unknown", "   ", "UNSPECIFIED", "${revision}", "[1.0,2.0)", "latest"]
)
def test_external_inventory_does_not_silently_certify_ambiguous_versions(version):
    doc = document()
    doc["components"][0]["version"] = version
    _, rows, warnings, _ = external_sbom.normalize(json.dumps(doc).encode())
    assert rows[0]["version"] == version
    assert warnings == ["unresolved_components"]


def test_job_counts_show_historical_observation_severity_and_distinguish_missing_results(job):
    run, lease, _, viewer = job
    client = APIClient()
    client.force_authenticate(viewer)
    url = f"/api/v1/scan-runs/{run.pk}/jobs"
    assert "severity_counts" not in client.get(url).data["results"][0]
    execution.store_report(lease["attempt_id"], report([result()]))
    execution.finalize(lease["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    Finding.objects.update(status="resolved", severity="high")
    run.jobs.create(scanner="checkov", status="succeeded", coverage="complete")
    run.jobs.create(scanner="syft", status="succeeded", coverage="complete")
    run.jobs.create(scanner="codeql", status="failed", coverage="error")
    for level in ("info", "unknown"):
        Observation.objects.update(severity=level)
        response = client.get(url)
        validate("JobList", response)
        rows = {j["scanner"]: j for j in response.data["results"]}
        assert rows["semgrep"]["severity_counts"] == {level: 1}
        assert rows["checkov"]["severity_counts"] == {}
        assert "severity_counts" not in rows["syft"]
        assert "severity_counts" not in rows["codeql"]
        assert b"demo.py" not in response.content


@pytest.mark.parametrize("purl", ["pkg:npm/lodash@3.0.0", "pkg:npm/lodash"])
def test_external_inventory_flags_missing_or_inconsistent_purl_versions(purl):
    doc = document()
    doc["components"][0]["purl"] = purl
    _, rows, warnings, _ = external_sbom.normalize(json.dumps(doc).encode())
    assert rows[0]["version"] == "4.17.20"
    assert rows[0]["purl"] == purl
    assert warnings == ["inconsistent_package_version"]
