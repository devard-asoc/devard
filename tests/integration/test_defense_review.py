from uuid import uuid4

import pytest
from core.finding_lifecycle_models import CorrelationLink
from core.models import Artifact, Finding, Observation, Occurrence, Project, ScanRun, SourceSnapshot
from django.contrib.auth import get_user_model
from django.utils import timezone

from tests.integration.test_dashboard import client, validate
from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db


def endpoint(project_id):
    return f"/api/v1/projects/{project_id}/defense-review"


def cards(project, titles, **kwargs):
    return Finding.objects.bulk_create(
        [
            Finding(
                project=project,
                title=title,
                rule_id="fixture",
                severity="medium",
                path="src/sample.py",
                fingerprint=uuid4().hex * 2,
                **kwargs,
            )
            for title in titles
        ]
    )


def link(user, left, right, kind="confirmed", active=True):
    CorrelationLink.objects.create(
        left=left,
        right=right,
        kind=kind,
        active=active,
        revision=1,
        reason="Synthetic review",
        updated_by=user,
    )


def member_ids(group):
    return frozenset(item["id"] for item in group["members"])


def record(run, scanner, rows):
    task, _ = run.jobs.get_or_create(scanner=scanner, defaults={"status": "succeeded"})
    attempt = task.attempts.create(
        attempt_number=task.attempts.count() + 1,
        status="succeeded",
        runner_id="fixture",
        fencing_token=1,
        lease_expires_at=timezone.now(),
        hard_deadline=timezone.now(),
    )
    artifact = Artifact.objects.create(
        attempt=attempt, object_key="fixture", sha256="b" * 64, size=1
    )
    for index, (finding, location) in enumerate(rows):
        obs = Observation.objects.create(
            attempt=attempt,
            artifact=artifact,
            result_index=index,
            severity="medium",
            original_severity="medium",
            provenance={"scanner": scanner},
            location=location,
        )
        Occurrence.objects.create(finding=finding, snapshot=run.snapshot, observation=obs)


def test_empty_project_read_access_and_validation(job):
    run, _, _, viewer = job
    url = endpoint(run.project_id)
    api = client(viewer)
    response = api.get(url)
    assert response.status_code == 200
    validate("DefenseReview", response)
    data = response.json()
    assert data["total"] == data["active"] == 0 and data["groups"] == []
    assert data["counts"] == {"confirmed": 0, "hypothesis": 0, "shared": 0, "single": 0}
    assert api.post(url, {}, format="json").status_code == 405
    for params in ({"kind": "other"}, {"page": "invalid"}, {"page": 0}, {"page": -1}):
        assert api.get(url, params).status_code == 400
    assert api.get(endpoint(uuid4())).status_code == 404
    outsider = get_user_model().objects.create_user(username="outsider", is_staff=True)
    assert client(outsider).get(url).status_code == 404


def test_manual_groups_respect_project_scope_status_and_review_kind(job):
    run, _, actor, viewer = job
    project = run.project
    a, b, c, d, e, solo = cards(project, "abcdef")
    (closed,) = cards(project, ["closed"], status="resolved")
    (ignored,) = cards(project, ["ignored"], disposition="false_positive")
    other = Project.objects.create(organization=project.organization, name="other")
    (foreign,) = cards(other, ["foreign"])
    # Include a confirmed cycle and two separate hypotheses sharing a member.
    for left, right in [
        (a, b),
        (c, b),
        (c, a),
        (closed, solo),
        (solo, ignored),
        (solo, foreign),
        (foreign, a),
    ]:
        link(actor, left, right)
    link(actor, c, d, "hypothesis")
    link(actor, d, e, "hypothesis")
    link(actor, e, solo, active=False)

    api, url = client(viewer), endpoint(project.id)
    response = api.get(url)
    validate("DefenseReview", response)
    data = response.json()
    assert [data[key] for key in ("total", "active", "resolved", "false_positive")] == [8, 6, 1, 1]
    assert data["counts"] == {"confirmed": 1, "hypothesis": 2, "shared": 0, "single": 1}
    assert data["kind"] == "confirmed"
    (group,) = data["groups"]
    assert group["basis"] == "confirmed" and group["size"] == 3
    assert member_ids(group) == {str(f.id) for f in (a, b, c)}
    hypotheses = api.get(url, {"kind": "hypothesis"}).json()["groups"]
    assert all(g["basis"] == "hypothesis" for g in hypotheses)
    assert {member_ids(g) for g in hypotheses} == {
        frozenset([str(c.id), str(d.id)]),
        frozenset([str(d.id), str(e.id)]),
    }
    (single,) = api.get(url, {"kind": "single"}).json()["groups"]
    assert member_ids(single) == {str(solo.id)}


def test_shared_evidence_requires_exact_match_in_one_snapshot(job):
    run, _, actor, viewer = job
    a, b, elsewhere, later = cards(run.project, "abcd")
    source = {"path": a.path, "start_line": 1}
    record(
        run,
        "codeql",
        [(a, source), (a, source), (b, source), (elsewhere, {"path": "other/sample.py"})],
    )
    snapshot = SourceSnapshot.objects.create(
        project=run.project,
        uploaded_by=actor,
        manifest={},
        object_key="later",
        archive_sha256="c" * 64,
    )
    other = ScanRun.objects.create(
        project=run.project,
        snapshot=snapshot,
        created_by=actor,
        idempotency_key="later",
        request_sha256="b" * 64,
        profile={},
    )
    record(other, "codeql", [(later, source)])
    x, y, z = cards(run.project, "xyz", fingerprint_version="sca-component-v1")
    record(
        run,
        "grype",
        [
            (
                f,
                {
                    "package_name": "sample",
                    "package_version": version,
                    "purl": f"pkg:npm/sample@{version}",
                },
            )
            for f, version in [(x, "1.0"), (y, "1.0"), (z, "2.0")]
        ],
    )

    api, url = client(viewer), endpoint(run.project_id)
    response = api.get(url)
    validate("DefenseReview", response)
    assert b"sample.py" not in response.content
    data = response.json()
    assert data["kind"] == "shared"
    assert data["counts"] == {"confirmed": 0, "hypothesis": 0, "shared": 2, "single": 3}
    assert {g["basis"]: member_ids(g) for g in data["groups"]} == {
        "file": {str(a.id), str(b.id)},
        "component": {str(x.id), str(y.id)},
    }
    link(actor, a, x, "hypothesis")
    after = api.get(url).json()
    assert after["kind"] == "hypothesis"
    assert after["counts"] == {"confirmed": 0, "hypothesis": 1, "shared": 0, "single": 5}


def test_group_and_member_pages_cover_entire_project(job):
    run, _, actor, viewer = job
    rows = cards(run.project, [f"Finding {i:03d}" for i in range(105)])
    api, url = client(viewer), endpoint(run.project_id)
    first = api.get(url).json()
    assert first["kind"] == "single" and first["counts"]["single"] == 105
    assert first["pages"] == 14 and len(first["groups"]) == 8
    groups = first["groups"]
    for page in range(2, 15):
        groups.extend(api.get(url, {"page": page}).json()["groups"])
    assert len(groups) == len({group["id"] for group in groups}) == 105
    assert set().union(*(member_ids(group) for group in groups)) == {str(f.id) for f in rows}

    for row in rows[1:21]:
        link(actor, rows[0], row)
    (group,) = api.get(url).json()["groups"]
    assert group["size"] == 21 and len(group["members"]) == 20
    response = api.get(url, {"kind": "confirmed", "group": group["id"], "page": 2})
    validate("DefenseReview", response)
    (last,) = response.json()["groups"]
    assert last["id"] == group["id"] and len(last["members"]) == 1
    assert member_ids(group) | member_ids(last) == {str(f.id) for f in rows[:21]}


def test_newest_evidence_across_personal_and_regular_codeql(job):
    from core.models import CodeQLLocation, PersonalCodeQLJob

    run, _, actor, viewer = job
    a, b = cards(run.project, "ab")
    loc = {"path": a.path, "cwes": ["CWE-200"]}
    record(run, "codeql", [(a, loc), (b, loc)])
    api, url = client(viewer), endpoint(run.project_id)
    assert api.get(url).json()["counts"]["shared"] == 1

    newer = SourceSnapshot.objects.create(
        project=run.project,
        uploaded_by=actor,
        manifest={},
        object_key="newer",
        archive_sha256="d" * 64,
    )
    personal = PersonalCodeQLJob.objects.create(snapshot=newer, owner=actor, status="succeeded")
    CodeQLLocation.objects.create(job=personal, finding=a, cwes=["CWE-284"])
    data = api.get(url).json()
    assert data["counts"]["single"] == 2
    assert {g["id"]: g["areas"] for g in data["groups"]} == {
        str(a.id): ["access"],
        str(b.id): ["data"],
    }

    record(run, "codeql", [(a, loc)])
    (shared,) = api.get(url).json()["groups"]
    assert shared["basis"] == "file" and shared["areas"] == ["data"]
    link(actor, a, b, active=False)
    assert api.get(url).json()["counts"]["single"] == 2


def test_categories_do_not_imply_relationships_or_reveal_evidence(job):
    run, _, actor, viewer = job
    a, b, c, d = cards(run.project, "abcd")
    metadata = {"cwes": ["CWE-284", "CWE-200", "CWE-284"], "context": "internal marker"}
    record(run, "semgrep", [(a, metadata), (b, metadata), (c, {"cwes": ["CWE-99999"]})])
    record(run, "gitleaks", [(d, {"path": d.path})])
    api, url = client(viewer), endpoint(run.project_id)
    result = api.get(url)
    validate("DefenseReview", result)
    assert result.json()["counts"]["single"] == 4
    assert b"internal marker" not in result.content
    assert {g["id"]: g["areas"] for g in result.json()["groups"]} == {
        str(a.id): ["access", "data"],
        str(b.id): ["access", "data"],
        str(c.id): ["review"],
        str(d.id): ["secrets"],
    }
    link(actor, a, b)
    link(actor, b, d)
    (group,) = api.get(url).json()["groups"]
    assert group["areas"] == ["access", "data", "secrets"]
    assert group["joint_impacts"] == ["privacy", "account_scope"]
    members = {m["id"]: m for m in group["members"]}
    assert members[str(a.id)]["related"] == [members[str(b.id)]["number"]]
    assert members[str(b.id)]["related_count"] == 2
    assert api.get(url, {"kind": "confirmed", "group": str(uuid4())}).status_code == 404


def test_combined_impacts_require_direct_confirmations_on_distinct_findings(job):
    run, _, actor, viewer = job
    a, b, c = cards(run.project, "abc")
    record(
        run, "semgrep", [(a, {"cwes": ["CWE-284", "CWE-200"]}), (b, {}), (c, {"cwes": ["CWE-798"]})]
    )
    link(actor, a, b)
    link(actor, b, c)
    link(actor, a, c, "hypothesis")
    api, url = client(viewer), endpoint(run.project_id)
    for kind in ("confirmed", "hypothesis"):
        (group,) = api.get(url, {"kind": kind}).json()["groups"]
        assert group["joint_impacts"] == []
        assert api.get(url, {"kind": kind, "group": group["id"], "page": 2}).status_code == 404


def test_dynamic_policy_findings_have_no_code_group_or_endpoint_in_response(job):
    from core.dast_models import DastOccurrence, DastRun, DastTarget

    run, _, actor, viewer = job
    target = DastTarget.objects.create(
        project=run.project,
        name="Mock",
        origin="https://example.invalid",
        network_ref="mock",
        created_by=actor,
    )
    dynamic = DastRun.objects.create(
        target=target,
        created_by=actor,
        target_revision=1,
        scanner="fixture",
        profile={},
        idempotency_key="demo",
        request_sha256="1" * 64,
        status="completed",
    )
    for row, cwe in zip(cards(run.project, "ab"), ["CWE-614", "CWE-693"], strict=True):
        DastOccurrence.objects.create(
            run=dynamic,
            finding=row,
            cwe=cwe,
            template_id="fixture",
            endpoint="/internal-marker",
            evidence={"request": "private-marker"},
        )
    response = client(viewer).get(endpoint(run.project_id))
    validate("DefenseReview", response)
    assert response.json()["counts"]["single"] == 2
    assert all(g["areas"] == ["configuration"] for g in response.json()["groups"])
    assert b"internal-marker" not in response.content
    assert b"private-marker" not in response.content
    assert b"example.invalid" not in response.content
