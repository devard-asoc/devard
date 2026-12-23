from copy import deepcopy

import pytest
from core import codeql_ci, execution
from core.codeql_findings import complete
from core.models import Finding, Observation, PersonalCodeQLJob
from rest_framework.test import APIClient

from scanners.adapters.semgrep.parser import RULES
from tests.integration.test_codeql_ci import sarif
from tests.integration.test_dashboard import validate
from tests.integration.test_execution import job as job
from tests.unit.test_semgrep import report, result

pytestmark = pytest.mark.django_db


def evidence(user, finding):
    client = APIClient()
    client.force_authenticate(user)
    response = client.get(f"/api/v1/findings/{finding.id}/enrichment")
    assert response.status_code == 200
    validate("FindingEnrichment", response)
    return response.data["evidence"][0]


def finish(lease, results):
    execution.store_report(lease["attempt_id"], report(results))
    return execution.finalize(lease["attempt_id"], {"exit_code": 0, "outcome": "completed"})


def test_semgrep_keeps_pinned_rule_and_actual_engine_separate(job):
    _, lease, _, viewer = job
    item = result()
    item["extra"].update(severity="INFO", metadata={"security-severity": "Critical"})
    finish(lease, [item])
    finding = Finding.objects.get()
    assert finding.severity == "high"
    details = evidence(viewer, finding)["sast"]
    assert details == {
        "policy": "code-security-v1",
        "source": "rule-level",
        "rule_level": "ERROR",
        "engine_level": "INFO",
    }
    observation = Observation.objects.get()
    observation.location.pop("sast")
    observation.save(update_fields=["location"])
    assert evidence(viewer, finding)["sast"] == details
    observation.provenance["rules_sha256"] = "a" * 64
    observation.save(update_fields=["provenance"])
    assert evidence(viewer, finding)["sast"]["source"] == "recorded"


def test_semgrep_rejects_import_if_catalog_changed_after_job_admission(job):
    run, lease, *_ = job
    task = run.jobs.get()
    task.profile["rules_sha256"] = "a" * 64
    task.save(update_fields=["profile"])
    assert finish(lease, [result()])["status"] == "failed"
    assert not Observation.objects.exists()


def test_semgrep_recurrent_card_promotes_without_rewriting_observations(job):
    run, lease, user, _ = job
    item = result()
    assert RULES[item["check_id"]][1] == "high"
    finish(lease, [item])
    first = Observation.objects.get()
    Finding.objects.update(severity="info")
    from core.services import create_run

    create_run(user, run.project_id, run.snapshot_id, "repeat")
    finish(execution.lease("runner-b"), [item])
    assert Finding.objects.get().severity == "high"
    assert Observation.objects.count() == 2
    assert Observation.objects.get(id=first.id).location == first.location


def test_ci_keeps_diagnostic_and_recovers_old_ratings_only_from_authorized_report(
    job, settings, monkeypatch
):
    run, lease, user, viewer = job
    settings.CODEQL_CI_PROJECTS = {str(run.project_id)}
    codeql_ci.enqueue(run, temporal=False)
    document = sarif()
    props = document["runs"][0]["tool"]["driver"]["rules"][0]["properties"]
    props["problem.severity"] = "recommendation"
    document["runs"][0]["results"][0]["level"] = "warning"
    monkeypatch.setattr(codeql_ci, "scan", lambda *args: document)
    finish(lease, [])
    assert codeql_ci.process_next(None, None)
    finding, obs = Finding.objects.get(), Observation.objects.get()
    assert (obs.severity, obs.original_severity) == ("high", "recommendation")
    details = evidence(viewer, finding)["sast"]
    assert details["result_level"] == "warning" and details["security_score"] == 7.5
    obs.location.pop("sast")
    obs.original_severity = "high"
    obs.save(update_fields=["location", "original_severity"])
    assert evidence(user, finding)["sast"] == details
    monkeypatch.setattr("core.finding_enrichment.artifact_json", lambda *_: pytest.fail("raw read"))
    assert evidence(viewer, finding)["sast"]["source"] == "recorded"
    assert "sast" not in Observation.objects.get().location


def test_manual_codeql_preserves_risk_and_uses_correct_result_for_each_fingerprint(job):
    run, _, user, viewer = job

    def ingest(score):
        task = PersonalCodeQLJob.objects.create(snapshot=run.snapshot, owner=user, status="running")
        document = sarif()
        part = document["runs"][0]
        part["tool"]["driver"]["rules"][0]["properties"]["security-severity"] = score
        first = part["results"][0]
        first.update(level="error", partialFingerprints={"id": "one"})
        second = deepcopy(first)
        second.update(level="note", partialFingerprints={"id": "two"})
        part["results"].append(second)
        complete(task, document)

    ingest("9.4")
    ingest("4.5")
    assert Finding.objects.count() == 2
    assert set(Finding.objects.values_list("severity", flat=True)) == {"critical"}
    items = [evidence(user, f) for f in Finding.objects.all()]
    assert {item["sast"]["result_level"] for item in items} == {"error", "note"}
    assert all(
        item["severity"] == "medium" and item["sast"]["security_score"] == 4.5 for item in items
    )
    assert evidence(viewer, Finding.objects.first())["sast"]["source"] == "recorded"
