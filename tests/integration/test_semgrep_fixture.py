"""Optional real-engine regression on inert constants. No project input or network feeds."""

import io
import json
import os
import subprocess
import zipfile
from pathlib import Path

import pytest
from core import execution
from core.models import Finding, Observation
from core.services import create_run, upload_snapshot
from core.views import scanner_profile_metadata
from django.core.files.uploadedfile import SimpleUploadedFile
from rest_framework.test import APIClient

from tests.integration.test_execution import fixture_project

pytestmark = pytest.mark.django_db


def test_semgrep_constant_fixture_survives_ingest_and_finding_detail(settings, tmp_path):
    cli = os.environ.get("DEVARD_TEST_SEMGREP")
    if not cli:
        pytest.skip("Set DEVARD_TEST_SEMGREP to an installed offline Semgrep binary")
    project, user, _ = fixture_project(settings, tmp_path, "1.145.0")
    sources = {
        "one.py": "eval('1 + 1')\n",
        "two.js": "eval('2 + 2');\n",
        "three.ts": "eval('3 + 3');\n",
        "review.py": "# direction marker \u202e\n",
        "logic.py": "def check(code):\n    return code != 200 or code != 201\n",
        "clean.py": "print(4 + 4)\n",
        # Parsed as text only. No Java compilation, database URL or actual connection.
        "Example.java": (
            "class Example { void demo(String url, String user) throws Exception {\n"
            '  java.sql.DriverManager.getConnection(url, user, "");\n'
            "} }\n"
        ),
        "Plain.java": "class Plain { int value() { return 2 + 2; } }\n",
    }
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as z:
        for name, value in sources.items():
            z.writestr(name, value)
    snapshot = upload_snapshot(user, project.id, SimpleUploadedFile("demo.zip", output.getvalue()))
    run, _ = create_run(user, project.id, snapshot.id, "local-constant-fixture")
    attempt = execution.lease("fixture")["attempt_id"]
    folder = tmp_path / "input"
    folder.mkdir()
    for name, value in sources.items():
        (folder / name).write_text(value)
    (folder / ".semgrepignore").touch()
    config = Path("scanners/adapters/semgrep/rules.yaml").resolve()
    proc = subprocess.run(
        [
            str(Path(cli).absolute()),
            "scan",
            "--oss-only",
            "--config",
            str(config),
            "--metrics=off",
            "--no-git-ignore",
            "--disable-version-check",
            "--disable-nosem",
            "--max-target-bytes=0",
            "--jobs=1",
            "--timeout=30",
            "--json",
            ".",
        ],
        env={
            "HOME": str(tmp_path),
            "PATH": str(Path(cli).absolute().parent) + os.pathsep + os.environ["PATH"],
        },
        cwd=folder,
        capture_output=True,
        check=True,
        timeout=90,
    )
    native = json.loads(proc.stdout)
    assert not native["errors"]
    # Several rules may match the same expression. Check the files separately
    # from the ingestion count so that a second matching rule isn't a failure.
    assert {item["path"] for item in native["results"]} == {
        "Example.java", "one.py", "three.ts", "two.js", "review.py", "logic.py"
    }
    execution.store_report(attempt, proc.stdout)
    execution.finalize(attempt, {"exit_code": 0, "outcome": "completed"})
    run.refresh_from_db()
    assert run.coverage == "complete"
    assert Observation.objects.count() == Finding.objects.count() == len(native["results"])
    for obs in Observation.objects.all():
        rating = obs.location["sast"]
        assert rating["engine_level"] == native["results"][obs.result_index]["extra"]["severity"]
        assert rating["policy"] == "code-security-v1"
        assert rating["source"] in {"rule-security", "rule-level"}
    assert {
        "appsec.review.source.direction-override",
        "appsec.logic.python.disjoint-inequalities",
    } <= set(Finding.objects.values_list("rule_id", flat=True))
    client = APIClient()
    client.force_authenticate(user)
    summary = client.get(f"/api/v1/projects/{run.project_id}/overview").data["sast_summary"][0]
    assert summary["latest_coverage"] == "complete"
    assert sum(summary[k] for k in ("priority", "medium_low", "review", "quality")) == len(
        native["results"]
    )
    detail = client.get(f"/api/v1/scan-runs/{run.id}")
    assert detail.status_code == 200
    assert detail.data["scanner_profile"]["semgrep_language_counts"]["python"] > 0
    assert detail.data["scanner_profile"]["semgrep_language_counts"]["java"] > 0
    job = client.get(f"/api/v1/scan-runs/{run.id}/jobs").data["results"][0]
    assert sum(job["severity_counts"].values()) == len(native["results"])
    assert job["attempt"]["semgrep_coverage"]["scanned_files"] == len(sources)
    for finding in Finding.objects.all():
        response = client.get(f"/api/v1/findings/{finding.id}")
        assert response.status_code == 200
        assert response.data["occurrences"][0]["provenance"]["scanner"] == "semgrep"


def test_profile_breakdown_is_bound_to_exact_saved_rules():
    from scanners.adapters.semgrep.languages import PROFILE_ID
    from scanners.adapters.semgrep.parser import POLICY_SHA256, RULE_LANGUAGES

    profile = {"id": PROFILE_ID, "rules_sha256": POLICY_SHA256, "rule_count": len(RULE_LANGUAGES)}
    field = "semgrep_language_counts"
    total = scanner_profile_metadata(profile)[field]
    assert total["javascript"] == sum("javascript" in langs for langs in RULE_LANGUAGES.values())
    key = next(key for key, langs in RULE_LANGUAGES.items() if len(langs) > 1)
    narrowed = dict(profile, rule_count=1, semgrep_rules=[key])
    assert scanner_profile_metadata(narrowed)[field] == {lang: 1 for lang in RULE_LANGUAGES[key]}
    for change in (
        {"id": "different"},
        {"rules_sha256": "0" * 64},
        {"rule_count": 2},
        {"semgrep_rules": ["unknown"]},
        {"semgrep_rules": [7]},
        {"semgrep_rules": None},
    ):
        assert field not in scanner_profile_metadata({**narrowed, **change})
