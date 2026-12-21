"""Opt-in local integration exercise. Only the fixed, generated Git fixture is scanned."""

import io
import json
import os
import subprocess
import zipfile
from pathlib import Path

import pytest
from core import execution
from core.models import Finding, ScanRun, SourceImport
from core.storage import read_bytes

from services.fetcher.__main__ import process_one
from tests.gitlab_fixture import gitlab_server as gitlab_server
from tests.integration.test_execution import fixture_project
from tests.integration.test_repositories import source as source
from tests.integration.test_repositories import submit

VERSION = json.loads(Path("infra/dev/images.json").read_text())["semgrep"]["tag"]


@pytest.fixture
def job(settings, tmp_path):
    # The repository fixture only needs a project reference. Do not enqueue the
    # ZIP run used by the normal execution tests.
    project, user, viewer = fixture_project(settings, tmp_path, scanner_version=VERSION)
    project.name = "Devard Git Demo"
    project.save(update_fields=["name"])
    return ScanRun(project=project), None, user, viewer


def scan_fixture(snapshot, tmp_path):
    # Never execute the sample, extract arbitrary paths or scan the working tree.
    with zipfile.ZipFile(io.BytesIO(read_bytes(snapshot.object_key, 64 * 1024))) as archive:
        assert archive.namelist().count("demo.py") == 1
        assert archive.getinfo("demo.py").file_size == len(b"eval(value)\n")
        sample = archive.read("demo.py")
        assert sample == b"eval(value)\n"
    work = tmp_path / "sample"
    work.mkdir()
    (work / "demo.py").write_bytes(sample)
    scanner = Path(os.environ["DEVARD_DEMO_SEMGREP"])
    result = subprocess.run(
        [
            scanner,
            "scan",
            "--config",
            Path("scanners/adapters/semgrep/rules.yaml").resolve(),
            "--json",
            "--quiet",
            "--metrics=off",
            "--disable-version-check",
            "--jobs",
            "1",
            "demo.py",
        ],
        cwd=work,
        env={
            "HOME": str(tmp_path),
            "PATH": f"{scanner.parent}:/usr/bin:/bin",
            "TMPDIR": os.environ["TMPDIR"],
            "SEMGREP_SEND_METRICS": "off",
            "SEMGREP_ENABLE_VERSION_CHECK": "0",
        },
        capture_output=True,
        timeout=60,
    )
    if result.returncode:
        pytest.fail(f"Semgrep exited with {result.returncode}: {result.stderr.decode()[-600:]}")
    report = json.loads(result.stdout)
    assert report["version"] == VERSION and not report["errors"]
    assert report["paths"]["scanned"] == ["demo.py"]
    return result.stdout


@pytest.mark.django_db(transaction=True)
def test_one_local_git_scan(source, tmp_path):
    _, _, _, _, server, _ = source
    assert server.url.startswith("http://127.0.0.1:")
    print(f"\n1/4  Создан временный Git-репозиторий · main · {server.first[:12]}", flush=True)
    assert submit(source).status_code == 202
    assert process_one()
    imported = SourceImport.objects.get()
    assert imported.status == "completed", imported.diagnostic_code
    run = ScanRun.objects.get()
    assert run.id == imported.run_id
    origin = run.snapshot.origin
    assert origin["instance_url"] == server.url
    assert origin["commit_sha"] == server.first and origin["ref"] == "main"
    print("2/4  Devard получил снимок и проверил SHA коммита", flush=True)
    leased = execution.lease("local-demo")
    assert leased["run_id"] == str(run.id)
    print(f"3/4  Semgrep OSS {VERSION} проверяет учебный файл demo.py", flush=True)
    raw_report = scan_fixture(run.snapshot, tmp_path)
    execution.store_report(leased["attempt_id"], raw_report)
    execution.finalize(leased["attempt_id"], {"outcome": "completed", "exit_code": 0})
    run.refresh_from_db()
    assert (run.status, run.coverage) == ("completed", "complete")
    observations = run.jobs.get().attempts.get().observation_set.all()
    assert all(row.provenance["commit_sha"] == server.first for row in observations)
    findings = list(
        Finding.objects.filter(project=run.project)
        .order_by("rule_id")
        .values("rule_id", "severity", "path", "title")
    )
    assert len(findings) == observations.count()
    assert any(row["rule_id"] == "appsec.python.eval" for row in findings)
    summary = {
        "scope": "local-synthetic-fixture",
        "devard_commit": os.environ["DEVARD_DEMO_SHA"],
        "project": run.project.name,
        "branch": origin["ref"],
        "commit": server.first,
        "run_id": str(run.id),
        "status": run.status,
        "scanner": f"Semgrep OSS {VERSION}",
        "files_scanned": ["demo.py"],
        "findings": findings,
    }
    (Path(os.environ["TMPDIR"]) / "demo.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n"
    )
    print(f"4/4  Devard завершил проверку · срабатываний на учебном примере {len(findings)}")
    for item in findings:
        print(f"     {item['severity']} · {item['rule_id']} · {item['path']}")
