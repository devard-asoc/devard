import json

import pytest
from core import codeql_ci, execution
from core.gates import BASELINE, capture, verdict
from core.models import Artifact, Finding, Observation
from django.utils import timezone
from rest_framework.test import APIClient

from services.codeql import policies
from tests.integration.test_execution import job as job
from tests.unit.test_semgrep import report as semgrep_report

pytestmark = pytest.mark.django_db


def bind_language(run, language):
    run["automationDetails"] = {"id": language + "/"}
    run["tool"]["extensions"] = []
    run["properties"] = {}
    if pack := policies.manifest([language]).get(language):
        run["properties"]["devardPolicySha256"] = pack["sha256"]
        run["tool"]["extensions"].append({"rules": [{"id": rule} for rule in pack["rules"]]})


def sarif():
    report = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CodeQL",
                        "semanticVersion": "2.27.5",
                        "rules": [
                            {
                                "id": "py/configuration",
                                "properties": {
                                    "security-severity": "7.5",
                                    "tags": ["external/cwe/cwe-489"],
                                },
                            }
                        ],
                    }
                },
                "automationDetails": {"id": "python/"},
                "invocations": [{"executionSuccessful": True}],
                "results": [
                    {
                        "ruleId": "py/configuration",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "demo.py"},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    bind_language(report["runs"][0], "python")
    return report


def test_ci_codeql_full_run_gate_and_report(job, settings, monkeypatch):
    run, lease, user, viewer = job
    settings.CODEQL_PERSONAL_PROJECTS = {str(run.project_id)}
    settings.CODEQL_CI_PROJECTS = set()
    assert not codeql_ci.enabled(run.project_id)
    settings.CODEQL_CI_PROJECTS = {str(run.project_id)}
    codeql = codeql_ci.enqueue(run, temporal=False)
    execution.store_report(lease["attempt_id"], semgrep_report([]))
    assert (
        execution.finalize(lease["attempt_id"], {"outcome": "completed", "exit_code": 0})["status"]
        == "running"
    )
    monkeypatch.setattr(codeql_ci, "scan", lambda *args: sarif())
    assert codeql_ci.process_next(None, None)
    run.refresh_from_db()
    assert run.status == "completed"
    assert Observation.objects.get().attempt.job_id == codeql.id
    assert Finding.objects.get().fingerprint_version == "codeql-v1"
    inputs = capture(run, timezone.now())
    state, reasons, _ = verdict(inputs, {**BASELINE, "required_scanners": ["codeql", "semgrep"]})
    assert state == "fail"
    assert any(r["scanner"] == "codeql" and r["code"] == "blocking_severity" for r in reasons)
    client = APIClient()
    client.force_authenticate(user)
    details = client.get(f"/api/v1/projects/{run.project_id}/findings?scanner=codeql").data[
        "results"
    ][0]
    assert details["cwes"] == ["CWE-489"] and details["start_line"] == 1
    artifact = Artifact.objects.get(attempt__job=codeql)
    response = client.get(f"/api/v1/artifacts/{artifact.id}/download")
    assert response.status_code == 200
    assert "codeql.sarif" in response["Content-Disposition"]
    jobs_url = f"/api/v1/scan-runs/{run.id}/jobs"
    job_row = next(j for j in client.get(jobs_url).data["results"] if j["scanner"] == "codeql")
    assert job_row["attempts"][0]["report_id"] == artifact.id
    assert json.loads(b"".join(response.streaming_content)) == sarif()
    client.force_authenticate(viewer)
    assert client.get(f"/api/v1/artifacts/{artifact.id}/download").status_code == 403
    assert all(j["attempt"]["report_id"] is None for j in client.get(jobs_url).data["results"])


def test_ci_codeql_missing_bundle_cannot_pass(job, settings, monkeypatch):
    run, lease, *_ = job
    settings.CODEQL_CI_PROJECTS = {str(run.project_id)}
    codeql = codeql_ci.enqueue(run, temporal=False)

    def unavailable(*args):
        raise FileNotFoundError()

    monkeypatch.setattr(codeql_ci, "scan", unavailable)
    assert codeql_ci.process_next(None, None)
    codeql.refresh_from_db()
    assert codeql.status == "failed"
    execution.store_report(lease["attempt_id"], semgrep_report([]))
    assert (
        execution.finalize(lease["attempt_id"], {"outcome": "completed", "exit_code": 0})["status"]
        == "failed"
    )


def test_ci_worker_with_local_bundle(job, settings):
    import os
    from pathlib import Path

    bundle = os.environ.get("APPSEC_CODEQL_TEST_BUNDLE")
    if not bundle:
        pytest.skip("Set APPSEC_CODEQL_TEST_BUNDLE for the local Docker integration")
    run, lease, *_ = job
    settings.CODEQL_CI_PROJECTS = {str(run.project_id)}
    codeql = codeql_ci.enqueue(run, temporal=False)
    assert codeql_ci.process_next(
        Path(bundle), os.environ.get("DOCKER_CONTEXT", "colima-appsec-gitlab")
    )
    codeql.refresh_from_db()
    assert (codeql.status, codeql.coverage) == ("succeeded", "complete")
    execution.store_report(lease["attempt_id"], semgrep_report([]))
    assert (
        execution.finalize(lease["attempt_id"], {"outcome": "completed", "exit_code": 0})["status"]
        == "completed"
    )


def test_mixed_report_requires_each_scheduled_language_and_offsets_observations(job):
    from copy import deepcopy

    run, *_ = job
    snapshot = run.snapshot
    snapshot.manifest = [{"path": "demo.py"}, {"path": "web.ts"}]
    profile = codeql_ci.profile_for(snapshot.manifest)
    report = sarif()
    js = deepcopy(report["runs"][0])
    bind_language(js, "javascript")
    report["runs"].append(js)
    for part in report["runs"]:
        part["results"][0]["locations"] = []
    assert profile["languages"] == ["javascript", "python"]
    assert [
        row["result_index"] for row in codeql_ci.parse_report(json.dumps(report), snapshot, profile)
    ] == [0, 1]
    report["runs"].pop()
    with pytest.raises(ValueError, match="coverage"):
        codeql_ci.parse_report(json.dumps(report), snapshot, profile)


def test_mixed_build_dependent_languages_block_full_coverage(job, settings, monkeypatch):
    run, lease, *_ = job
    settings.CODEQL_CI_PROJECTS = {str(run.project_id)}
    snapshot = run.snapshot
    snapshot.manifest = [
        *snapshot.manifest,
        {"path": "lib.rs"},
        {"path": "View.swift"},
        {"path": "App.kt"},
    ]
    codeql = codeql_ci.enqueue(run, temporal=False)
    assert codeql.profile["uncovered_languages"] == ["Rust"]
    execution.store_report(lease["attempt_id"], semgrep_report([]))
    execution.finalize(lease["attempt_id"], {"outcome": "completed", "exit_code": 0})
    snapshot.save(update_fields=["manifest"])
    import copy

    document = sarif()
    original_run = document["runs"][0]
    document["runs"] = [copy.deepcopy(original_run) for _ in range(3)]
    for language, row in zip(["java", "python", "swift"], document["runs"]):
        bind_language(row, language)
    monkeypatch.setattr(codeql_ci, "scan", lambda *args: document)
    assert codeql_ci.process_next(None, None)
    codeql.refresh_from_db()
    run.refresh_from_db()
    assert codeql.status == "succeeded" and codeql.coverage == "partial"
    assert codeql.attempts.get().diagnostic_code == "codeql_uncovered:Rust"
    state, reasons, _ = verdict(
        capture(run, timezone.now()), {**BASELINE, "required_scanners": ["codeql"]}
    )
    assert state != "pass" and any(r["code"] == "incomplete_scanner" for r in reasons)


@pytest.mark.parametrize(
    "properties, expected",
    [
        ({"tags": ["maintainability", "correctness"]}, "info"),
        ({"tags": ["maintainability", "security"]}, "unknown"),
        ({"tags": ["maintainability"], "security-severity": "unavailable"}, "unknown"),
        ({"tags": ["reliability", "security"], "security-severity": "8.0"}, "high"),
        ({}, "unknown"),
    ],
)
def test_codeql_quality_observations_do_not_invent_security_ratings(properties, expected):
    from core.codeql_findings import rule_severity

    assert rule_severity({"properties": properties}) == expected


def test_registered_codeql_worker_uses_api_and_revocation_fences_report(job, settings):
    import hashlib
    import secrets

    from core.runner_models import RunnerIdentity

    run, _, user, _ = job
    from core.models import Membership

    Membership.objects.create(project=run.project, user=user, role="maintainer")
    settings.CODEQL_CI_PROJECTS = {"*"}
    codeql_ci.enqueue(run, temporal=False)
    token = "asoc_runner_" + secrets.token_urlsafe(32)
    identity = RunnerIdentity.objects.create(
        project=run.project,
        created_by=user,
        name="API CodeQL worker",
        token_sha256=hashlib.sha256(token.encode()).hexdigest(),
        scanners=["codeql"],
        admission="approved",
        admitted_by=user,
        admitted_at=timezone.now(),
    )
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION="Bearer " + token)
    response = client.post(
        "/api/v1/internal/runner/lease",
        {"runner_id": "codeql-test", "scanners": ["codeql"]},
        format="json",
    )
    assert response.status_code == 200, response.data
    lease = response.data
    assert lease["scanner"] == "codeql"
    client.credentials(HTTP_AUTHORIZATION="Bearer " + lease["capability"])
    base = "/api/v1/internal/runner/attempts/" + lease["attempt_id"]
    assert client.get(base + "/input").status_code == 200
    identity.revoked_at = timezone.now()
    identity.save(update_fields=["revoked_at"])
    response = client.put(
        base + "/report", json.dumps(sarif()), content_type="application/octet-stream"
    )
    assert response.status_code in {401, 403}, response.data


def test_codeql_profile_uses_selected_native_architecture(monkeypatch):
    from services.codeql.distribution import AMD64_TOOLS, BUNDLES

    monkeypatch.setenv("APPSEC_CODEQL_ARCHITECTURE", "amd64")
    profile = codeql_ci.profile_for([{"path": "main.go"}])
    assert profile["platform"] == "linux/amd64"
    assert profile["rules_sha256"] == BUNDLES["amd64"][1]
    assert profile["toolchains"]["go"] == AMD64_TOOLS["go"][2]


def test_full_local_run_includes_installed_codeql_without_making_subset_ci(job, settings):
    from core.services import create_run
    run, _, user, _ = job
    settings.CODEQL_CI_PROJECTS = {"*"}
    full, _ = create_run(user, run.project_id, run.snapshot_id, "full-installed-codeql")
    assert full.jobs.filter(scanner="codeql", required=True).exists()
    subset, _ = create_run(user, run.project_id, run.snapshot_id, "subset-installed-codeql", selected_scanners=["semgrep"])
    assert not subset.jobs.filter(scanner="codeql").exists()
    assert subset.profile["preliminary"] is True
