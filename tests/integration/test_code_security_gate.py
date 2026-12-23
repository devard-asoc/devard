import pytest
from core import gates
from core.models import ScannerJob
from django.utils import timezone

from tests.integration.test_execution import job as job
from tests.integration.test_gates import complete as complete

pytestmark = pytest.mark.django_db


@pytest.fixture
def clean(complete):
    run, *_ = complete
    inputs = gates.capture(run, timezone.now())
    inputs["observations"] = []
    assert gates.verdict(inputs, gates.BASELINE)[0] == "pass"
    return inputs


def test_pinned_documents_and_inventory_are_unchanged():
    # Published digests before static v3. CI checks can outlive their admitting release.
    historical = {**gates.LEGACY_POLICIES, "external-inventory-v1": gates.INVENTORY_POLICY}
    assert {k: gates.digest(v) for k, v in historical.items()} == {
        "static-zip-v1": "21b8cd23176a5b393af697fbb13ff4e9087063956e11ec80ae58cf88a230180b",
        "static-gitlab-v1": "394e070cce6dc943bcbc7385016938a5db547df6c75f5e55b206fbd38489ee58",
        "static-gitlab-ci-v1": "2a21473ba06afc385e5a23200a01e507707bf2eb2dfd307d4685008201ea6e24",
        "static-gitlab-oidc-v1": "445982fc3b226f149bcffd65ce02e5f5ff5aee4824850a41d65dadd00b29f74e",
        "static-zip-v2": "1fe69e33b53feae6c6266b2708d9aef4377b26d56a2154980d14a619f17bda8c",
        "static-gitlab-v2": "adf1a9d10429e3826f4cd7119982484550e43a731cd5f163ad56cd20e61767d8",
        "static-gitlab-ci-v2": "93e47c67d410eaaafdd097dae98ba4a4615ab8c836089eda869980efdccafde3",
        "static-gitlab-oidc-v2": "7dd06090f782de5734adcf23685c7b7cc597605cae439935a47727452deee363",
        "external-inventory-v1": "418791c4e0bcd9e9aaf19b71121ce5a5be4788910dd964fbbd4bce24321bed77",
    }


@pytest.mark.parametrize(
    "field,value", [("semgrep_rules", ["demo"]), ("excluded_paths", ["generated/"])]
)
@pytest.mark.parametrize("scope", ["job", "run"])
def test_limited_semgrep_never_counts_as_full_in_v3(complete, scope, field, value):
    run, *_ = complete
    target = run if scope == "run" else run.jobs.get(scanner="semgrep")
    target.profile[field] = value
    target.save(update_fields=["profile"])
    inputs = gates.capture(run, timezone.now())
    inputs["observations"] = []
    assert gates.verdict(inputs, gates.BASELINE)[:2] == (
        "error",
        [gates.reason("restricted_semgrep", "semgrep")],
    )
    for version in ("static-zip-v1", "static-zip-v2"):
        assert gates.verdict(inputs, gates.LEGACY_POLICIES[version])[0] == "pass"


@pytest.mark.parametrize("plan", ["not_applicable", "private_only", "not_configured"])
def test_no_mandatory_scan_when_codeql_not_planned(clean, plan):
    clean["codeql_plan"] = plan
    assert gates.verdict(clean, gates.BASELINE)[0] == "pass"
    clean["jobs"].append({"scanner": "codeql", "status": "succeeded", "coverage": "complete"})
    assert gates.verdict(clean, gates.BASELINE)[:2] == (
        "error",
        [gates.reason("codeql_plan_mismatch", "codeql")],
    )


def test_persisted_plan_replay_does_not_depend_on_todays_jobs(complete):
    run, user, _ = complete
    run.profile["static_plan"] = [{"scanner": "codeql", "status": "scheduled"}]
    run.save(update_fields=["profile"])
    saved = gates.evaluate(user, run.id)
    assert saved.policy.version == "static-zip-v3"
    assert saved.inputs["codeql_plan"] == "scheduled"
    assert saved.status == "error"
    assert gates.reason("missing_scanner", "codeql") in saved.reasons
    ScannerJob.objects.create(run=run, scanner="codeql", status="succeeded", coverage="complete")
    assert gates.evaluate(user, run.id).status == "fail"  # Existing high Semgrep result.
    assert gates.verdict(saved.inputs, saved.policy.document)[:2] == (saved.status, saved.reasons)
    assert gates.verdict(saved.inputs, gates.LEGACY_POLICIES["static-zip-v2"])[0] == "fail"
    run.profile["ci_not_applicable"] = ["codeql"]
    assert gates.codeql_plan(run.profile) == "conflict"


@pytest.mark.parametrize("coverage,uncovered", [("partial", []), ("complete", ["Example"])])
def test_optional_codeql_job_must_also_be_complete(complete, coverage, uncovered):
    run, *_ = complete
    ScannerJob.objects.create(
        run=run,
        scanner="codeql",
        required=False,
        status="succeeded",
        coverage=coverage,
        profile={"uncovered_languages": uncovered},
    )
    inputs = gates.capture(run, timezone.now())
    inputs["observations"] = []
    assert gates.verdict(inputs, gates.BASELINE)[:2] == (
        "error",
        [gates.reason("incomplete_scanner", "codeql")],
    )
    assert gates.verdict(inputs, gates.LEGACY_POLICIES["static-zip-v2"])[0] == "pass"
    inputs["run_status"] = "running"
    assert gates.verdict(inputs, gates.BASELINE)[0] == "pending"


@pytest.mark.parametrize("scanner", ["codeql", "semgrep"])
@pytest.mark.parametrize(
    "level,status",
    [
        ("info", "pass"),
        ("low", "pass"),
        ("medium", "pass"),
        ("unknown", "error"),
        ("high", "fail"),
        ("critical", "fail"),
    ],
)
def test_rating_is_taken_from_observation_and_requires_scanner(clean, scanner, level, status):
    clean["observations"] = [{"scanner": scanner, "severity": level, "finding_id": "f", "id": "o"}]
    if scanner == "codeql":
        assert gates.verdict(clean, gates.BASELINE)[0] == "error"
        clean["jobs"].append({"scanner": "codeql", "status": "succeeded", "coverage": "complete"})
    assert gates.verdict(clean, gates.BASELINE)[0] == status


def test_all_source_and_identity_checks_also_apply_to_v3(clean):
    for policy in (gates.GITLAB_POLICY, gates.GITLAB_CI_POLICY, gates.GITLAB_OIDC_POLICY):
        status, reasons, _ = gates.verdict(clean, policy)
        assert status == "error"
        assert gates.reason("source_identity_missing") in reasons
        if policy is not gates.GITLAB_POLICY:
            assert gates.reason("ci_context_mismatch") in reasons
        if policy is gates.GITLAB_OIDC_POLICY:
            assert gates.reason("ci_identity_invalid") in reasons
