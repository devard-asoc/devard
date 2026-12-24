"""The project overview and registry must agree before and after pagination."""

import pytest
import yaml
from core.models import (
    CodeQLLocation,
    Finding,
    Observation,
    Occurrence,
    PersonalCodeQLJob,
    Project,
    ScanRun,
)
from core.sast_focus import FOCUS

from scanners.adapters.semgrep.parser import RULE_CONDITIONS, RULES
from tests.integration.test_dashboard import client, validate
from tests.integration.test_execution import job as job
from tests.integration.test_finding_run_filters import observe
from tests.integration.test_sast_ratings import finish
from tests.unit.test_semgrep import result

pytestmark = pytest.mark.django_db


def card(run, severity, rule):
    return Finding(
        project=run.project,
        title="Example",
        severity=severity,
        rule_id=rule,
        fingerprint=rule,
        path="demo.py",
    )


def test_semgrep_groups_do_not_lose_info_or_count_logic_as_security(job):
    run, lease, _, viewer = job
    logic = next(key for key in RULES if key.startswith("appsec.logic."))
    selected = [logic] + [
        next(
            key
            for key, (_, severity, _) in RULES.items()
            if severity == level and not key.startswith("appsec.logic.")
        )
        for level in ("high", "medium", "info", "low", "critical")
    ]
    finish(lease, [dict(result(), check_id=rule) for rule in selected])
    c = client(viewer)
    base = f"/api/v1/projects/{run.project_id}"
    overview = c.get(base + "/overview")
    validate("Overview", overview)
    semgrep, codeql = overview.data["sast_summary"]
    assert semgrep == {
        "scanner": "semgrep",
        "latest_coverage": "complete",
        "priority": 2,
        "medium_low": 2,
        "review": 1,
        "quality": 1,
    }
    assert codeql["latest_coverage"] == "no_job"
    for key in FOCUS:
        for scope in ({}, {"run_id": run.id}):
            rows = c.get(
                base + "/findings",
                {
                    "active_only": "true",
                    "scanner": "semgrep",
                    "source": "sast",
                    "sast_focus": key,
                    **scope,
                },
            ).data["results"]
            assert len(rows) == semgrep[key]
            if key == "quality":
                assert rows[0]["rule_id"] == logic
            if key == "review":
                assert rows[0]["severity"] == "info"
    Finding.objects.filter(rule_id=logic).update(status="resolved")
    Finding.objects.filter(severity="high").update(disposition="false_positive")
    revised = c.get(base + "/overview").data["sast_summary"][0]
    assert revised["quality"] == 0 and revised["priority"] == 1
    assert c.get(base + "/findings", {"sast_focus": "irrelevant"}).status_code == 400
    assert not c.get(base + "/findings", {"sast_focus": "priority", "source": "sca"}).data[
        "results"
    ]
    assert not c.get(base + "/findings", {"sast_focus": "priority", "scanner": "grype"}).data[
        "results"
    ]


def test_project_deduplicates_manual_and_ci_but_run_cannot_borrow_another_rating(job):
    run, _, user, viewer = job
    item = card(run, "high", "example")
    item.save()
    observe(run, item, "codeql", "info", 7)
    observe(run, item, "grype", "high", 8)
    manual = PersonalCodeQLJob.objects.create(snapshot=run.snapshot, owner=user)
    CodeQLLocation.objects.create(job=manual, finding=item, start_line=9)
    later = ScanRun.objects.create(
        project=run.project,
        snapshot=run.snapshot,
        created_by=user,
        idempotency_key="later",
        request_sha256="d" * 64,
        profile=run.profile,
    )
    observe(later, item, "codeql", "high", 10)
    later.jobs.update(coverage="partial")
    c = client(viewer)
    base = f"/api/v1/projects/{run.project_id}"
    semgrep, codeql = c.get(base + "/overview").data["sast_summary"]
    assert semgrep["priority"] == 0 and codeql["priority"] == 1
    assert codeql["quality"] == 0 and codeql["latest_coverage"] == "partial"

    def results(**params):
        return c.get(base + "/findings", params).data["results"]

    assert len(results(sast_focus="priority")) == 1
    assert not results(run_id=run.id, sast_focus="priority")
    assert not results(run_id=run.id, sast_focus="quality", severity="high")
    assert not results(run_id=run.id, sast_focus="quality", q="CWE-8")
    assert not results(run_id=run.id, sast_focus="quality", scanner="semgrep")
    (row,) = results(run_id=run.id, sast_focus="quality")
    assert row["severity"] == "info" and row["scanners"] == ["codeql"]
    assert row["start_line"] == 7 and row["cwes"] == ["CWE-7"]
    assert not results(run_id=later.id, sast_focus="quality")
    assert len(results(run_id=later.id, sast_focus="priority")) == 1


def test_enrichment_prefers_the_selected_run_before_the_history_limit(job):
    run, _, user, viewer = job
    item = card(run, "high", "example")
    item.save()
    observe(run, item, "codeql", "info", 7)
    old = Observation.objects.get()
    old.location["sast"] = {
        "policy": "code-security-v1",
        "source": "quality-tags",
        "problem_severity": "error",
    }
    old.save(update_fields=["location"])
    later = ScanRun.objects.create(
        project=run.project,
        snapshot=run.snapshot,
        created_by=user,
        idempotency_key="repeat",
        request_sha256="d" * 64,
        profile=run.profile,
    )
    observe(later, item, "codeql", "high", 10)
    current = Observation.objects.get(attempt__job__run=later)
    duplicates = Observation.objects.bulk_create(
        [
            Observation(
                attempt_id=current.attempt_id,
                artifact_id=current.artifact_id,
                result_index=i,
                severity="high",
                original_severity="warning",
                provenance=current.provenance,
                location=current.location,
            )
            for i in range(1, 102)
        ]
    )
    Occurrence.objects.bulk_create(
        [Occurrence(observation=obs, finding=item, snapshot=run.snapshot) for obs in duplicates]
    )
    c = client(viewer)
    endpoint = f"/api/v1/findings/{item.id}/enrichment"
    latest = c.get(endpoint).data["evidence"][0]
    assert latest["run_id"] == str(later.id) and latest["severity"] == "high"
    selected = c.get(endpoint, {"evidence_run_id": run.id})
    assert selected.status_code == 200
    earlier = selected.data["evidence"][0]
    assert earlier["run_id"] == str(run.id) and earlier["severity"] == "info"
    assert earlier["sast"]["problem_severity"] == "error"
    card_url = f"/api/v1/findings/{item.id}"
    detail = c.get(card_url, {"evidence_run_id": run.id})
    assert detail.status_code == 200
    row = detail.json()["occurrences"][0]
    assert row["observation_id"] == earlier["observation_id"] == str(old.id)
    assert row["provenance"]["run_id"] == str(run.id)
    assert row["location"]["start_line"] == 7
    assert "source_context" not in row and "snippet" not in row
    assert c.get(card_url, {"evidence_run_id": "bad"}).status_code == 400
    assert not selected.data["source_access"] and selected.data["dataflows"] == []
    assert c.get(endpoint, {"evidence_run_id": "bad"}).status_code == 400
    project = Project.objects.create(organization=run.project.organization, name="Foreign")
    foreign = ScanRun.objects.create(
        project=project,
        snapshot=run.snapshot,
        created_by=user,
        idempotency_key="foreign",
        request_sha256="e" * 64,
        profile={},
    )
    assert c.get(endpoint, {"evidence_run_id": foreign.pk}).status_code == 404
    assert Finding.objects.get().severity == "high"


def test_manual_codeql_groups_and_cursor_filter_the_entire_project(job):
    run, _, user, viewer = job
    task = PersonalCodeQLJob.objects.create(snapshot=run.snapshot, owner=user)
    levels = ["info"] * 115 + ["high"] * 101 + ["medium", "low", "unknown"]
    rows = Finding.objects.bulk_create([card(run, level, str(i)) for i, level in enumerate(levels)])
    CodeQLLocation.objects.bulk_create([CodeQLLocation(job=task, finding=row) for row in rows])
    base = f"/api/v1/projects/{run.project_id}"
    c = client(viewer)
    counts = c.get(base + "/overview").data["sast_summary"][1]
    assert counts == {
        "scanner": "codeql",
        "latest_coverage": "no_job",
        "priority": 101,
        "medium_low": 2,
        "review": 1,
        "quality": 115,
    }
    for key in FOCUS:
        ids = set()
        params = {"sast_focus": key, "active_only": "true", "scanner": "codeql"}
        while True:
            page = c.get(base + "/findings", params).data
            ids.update(row["id"] for row in page["results"])
            if not page["next_cursor"]:
                break
            assert page["next_cursor"] != params.get("cursor")
            params["cursor"] = page["next_cursor"]
        assert len(ids) == counts[key]
        assert not c.get(base + "/findings", {"sast_focus": key, "run_id": run.id}).data["results"]


@pytest.mark.parametrize(
    "profile,status,coverage,expected",
    [
        ({"excluded_paths": ["excluded/"]}, "succeeded", "complete", "limited"),
        ({}, "running", "unknown", "pending"),
        ({}, "failed", "error", "failed"),
        ({}, "succeeded", "unsupported", "unsupported"),
    ],
)
def test_summary_never_treats_missing_coverage_as_clean(job, profile, status, coverage, expected):
    run, _, _, viewer = job
    run.jobs.update(profile=profile, status=status, coverage=coverage)
    summary = client(viewer).get(f"/api/v1/projects/{run.project_id}/overview").data["sast_summary"]
    assert summary[0]["latest_coverage"] == expected
    assert sum(summary[0][k] for k in FOCUS) == 0


def test_rule_basis_requires_recorded_policy_and_ignores_report_message(job):
    run, lease, user, viewer = job
    entry = result()
    entry["extra"]["message"] = "private report message"
    finish(lease, [entry])
    finding = Finding.objects.get()
    obs = Observation.objects.get()
    url = f"/api/v1/findings/{finding.id}"
    for actor in (user, viewer):
        response = client(actor).get(url, {"evidence_run_id": run.id})
        validate("Detail", response)
        row = response.json()["occurrences"][0]
        basis = row["rule_basis"]
        if actor == user:
            assert yaml.safe_load(basis.pop("condition")) == RULE_CONDITIONS[entry["check_id"]]
        assert basis == {"kind": "pattern", "message": RULES[entry["check_id"]][0]}
        assert row["observation_id"] == str(obs.id)
        assert ("snippet" in row) == (actor == user)
        assert b"private report message" not in response.content
    obs.provenance["rules_sha256"] = "b" * 64
    obs.save(update_fields=["provenance"])
    assert "rule_basis" not in client(viewer).get(url).json()["occurrences"][0]
