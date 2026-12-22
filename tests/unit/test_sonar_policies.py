"""Synthetic JSON, worker transfer and SonarScanner argument tests. No external server."""

import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import zipfile
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from services.sonar import __main__ as worker
from services.sonar import policies
from services.sonar.languages import PROFILE

JOB = {"image": "approved-cli", "profile": PROFILE}


def test_json_object_scopes_unicode_and_line_numbers():
    raw = (
        "\ufeff[{\r\n"
        '  "name": 0, "child": {"name": 0},\r\n'
        '  "n\\u0061me"\n: 1,\r'
        '  "child": {"x": 2, "x": 3},\n'
        '  "😸": 0, "\\ud83d\\ude38": 1\n'
        '}, {"name": 4}]'
    )
    assert list(policies.violations(raw.encode())) == [
        ("duplicate-json-key", 3),
        ("duplicate-json-key", 5),
        ("duplicate-json-key", 6),
    ]


def test_only_unquoted_nonfinite_numbers_and_unpaired_surrogates():
    raw = (
        b'["NaN, -Infinity, Infinity",\n'
        b"NaN, NaN,\n"
        b"Infinity,\n"
        b"-Infinity,\n"
        b'"\\udc00",\n'
        b'{"\\ud800": 0}]'
    )
    assert list(policies.violations(raw)) == [
        ("nonfinite-json-number", 2),
        ("nonfinite-json-number", 3),
        ("nonfinite-json-number", 4),
        ("unpaired-json-surrogate", 5),
        ("unpaired-json-surrogate", 6),
    ]


@pytest.mark.parametrize(
    "raw",
    [
        b'{"a":1,"A":2,"b":{"a":3},"c":[{"a":4},{"a":5}]}',
        b'{"quote":"\\"key\\":1, \\"key\\":2, } { Infinity", "values":[1e999, 0.4]}',
        b'["\\ud83d\\ude38", "\\\\ud800", {"NaN":"Infinity"}]',
        '{"é":1,"e\\u0301":2}'.encode(),
    ],
)
def test_valid_json_is_clean(raw):
    assert not list(policies.violations(raw))


def test_only_generated_generic_issues_no_source_values(tmp_path, capsys):
    (tmp_path / "source.json").write_text(
        '{"private-key": 12, "private-key": "private-value", "value": NaN}'
    )
    (tmp_path / "devard-issues.json").write_text(
        '{"rules":[{"engineId":"untrusted"}],"issues":[{"ruleId":"untrusted"}]}'
    )
    (tmp_path / "broken.json").write_bytes(b'{"private":NaN,')
    (tmp_path / "malformed.json").write_bytes(b"\xff")
    (tmp_path / "deep.json").write_text("[" * 2000 + "]" * 2000)
    (tmp_path / "ignored.txt").write_text("[NaN]")
    (tmp_path / ".hidden").mkdir()
    (tmp_path / ".hidden" / "config.json").write_text("[NaN]")
    raw = policies.external_report(tmp_path, JOB, JOB["image"])
    assert b"private" not in raw and b"untrusted" not in raw
    assert "private" not in capsys.readouterr().out
    report = json.loads(raw)
    assert set(report) == {"rules", "issues"}
    assert {rule["id"] for rule in report["rules"]} == policies.RULES.keys()
    for rule in report["rules"]:
        assert rule["engineId"] == "devard-json"
        assert rule["type"] == "BUG" and rule["severity"] == "MAJOR"
        assert rule["impacts"] == [{"softwareQuality": "RELIABILITY", "severity": "MEDIUM"}]
    assert report["issues"] == [
        {
            "ruleId": rule,
            "primaryLocation": {
                "filePath": "source.json",
                "message": policies.RULES[rule][1],
                "textRange": {"startLine": 1},
            },
        }
        for rule in ("duplicate-json-key", "nonfinite-json-number")
    ]


@pytest.mark.parametrize(
    "changes",
    [
        {"profile": "python-static-v1"},
        {"profile": "dotnet-build-v1"},
        {"image": "another-approved-image"},
        {"build": {"commands": {"build": {"cwd": ".", "argv": ["true"]}}}},
    ],
)
def test_build_and_legacy_profiles_cannot_opt_into_import(tmp_path, changes):
    (tmp_path / "config.json").write_text("[Infinity]")
    assert policies.external_report(tmp_path, {**JOB, **changes}, JOB["image"]) is None


def test_json_policies_bound_files_bytes_and_report_size(tmp_path, monkeypatch):
    for path in ["a.json", "b.json", "c.json"]:
        (tmp_path / path).write_text("[NaN,\nNaN]")

    def issues():
        report = policies.external_report(tmp_path, JOB, JOB["image"])
        return json.loads(report)["issues"] if report else []

    monkeypatch.setattr(policies, "MAX_FILES", 2)
    assert len(issues()) == 4
    monkeypatch.setattr(policies, "MAX_TOTAL_BYTES", 10)
    assert len(issues()) == 2
    monkeypatch.setattr(policies, "MAX_ISSUES", 1)
    assert len(issues()) == 1
    monkeypatch.setattr(policies, "MAX_FILE_BYTES", 4)
    assert not issues()
    monkeypatch.setattr(policies, "MAX_FILE_BYTES", 10)
    monkeypatch.setattr(policies, "MAX_REPORT_BYTES", 10)
    with pytest.raises(ValueError, match="Oversized"):
        issues()


def test_source_only_snapshot_cannot_select_its_own_report(tmp_path):
    source = tmp_path / "input.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr(
            "sonar-project.properties", "sonar.externalIssuesReportPaths=devard-issues.json"
        )
        archive.writestr("devard-issues.json", '{"rules":[],"issues":[{"ruleId":"invented"}]}')
        archive.writestr("asoc-build.sh", "exit 1")
    directory = tmp_path / "input"
    worker.extract(source, directory)
    assert [path.name for path in directory.iterdir()] == ["devard-issues.json"]
    assert policies.external_report(directory, JOB, JOB["image"]) is None


def test_worker_sends_only_its_own_digest_bound_report(tmp_path, monkeypatch):
    path = tmp_path / "devard-issues.json"
    path.write_text('{"source-defined":NaN}')
    origin = "http://192.0.2.1:9000"
    job = {
        **JOB,
        "id": "job",
        "project_id": "id",
        "project_key": "example",
        "server_ref": "server",
        "report_origin": origin,
        "commit_sha": "1" * 40,
        "deadline": (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat(),
    }
    config = {**job, "network_id": "fixture", "analysis_token": "unused"}
    calls = []

    def docker(*args, extra_env=None):
        if args[0] == "create":
            calls.append(("create", extra_env["DEVARD_REPORT_SHA256"]))
            assert args[-1] == worker.SCRIPT
            return b"fixture"
        if args[0] == "inspect":
            return b"true"
        if args[:3] == ("exec", "fixture", "head"):
            return f"ceTaskId=example\nprojectKey=example\nserverUrl={origin}".encode()
        if args[:3] == ("exec", "fixture", "sh"):
            return b"ready"
        if args[:3] == ("exec", "fixture", "touch"):
            calls.append(("start", args[-1]))
        return b""

    def run(args, **kwargs):
        if "tar" in args:
            with tarfile.open(fileobj=kwargs["stdin"]) as files:
                assert files.getnames() == ["devard-issues.json"]
        elif "sh" in args:
            assert "/tmp/devard-issues.json" in args[-1]
            payload = kwargs["input"]
            assert b"source-defined" not in payload
            assert json.loads(payload)["issues"][0]["ruleId"] == "nonfinite-json-number"
            calls.append(("report", hashlib.sha256(payload).hexdigest()))
        else:
            assert args[1] == "rm"
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(worker, "peer", lambda *args: origin)
    monkeypatch.setattr(worker, "docker", docker)
    monkeypatch.setattr(worker.subprocess, "run", run)
    assert worker.scanner(config, job, tmp_path, lambda: None) == "example"
    assert [call for call, _ in calls] == ["create", "report", "start"]
    assert calls[0][1] == calls[1][1]


@pytest.mark.skipif(not shutil.which("sha256sum"), reason="requires the scanner checksum utility")
@pytest.mark.parametrize("case", ["valid", "tampered", "build", "untrusted", "user-build"])
def test_cli_import_is_checked_before_scanning(tmp_path, case):
    for name in ("input", "private"):
        (tmp_path / name).mkdir()
    private = tmp_path / "private"
    (private / "asoc-start").touch()
    (private / "devard-issues.json").write_bytes(b"wrong" if case == "tampered" else b"report")
    if case in {"build", "user-build"}:
        (private / "asoc-build.sh").write_text("touch build-ran")
    # Exercise the worker shell in an isolated directory, with no SonarScanner or network.
    script = worker.SCRIPT.replace("/tmp/", "private/").replace("/input", "input")
    stub = """
sleep() { :; }
timeout() {
    test "$2" = sonar-scanner || return 1
    printf '%s\\n' "$@" > arguments
    mkdir -p private/asoc-work
    touch private/asoc-work/report-task.txt
}
"""
    env = {
        "PATH": os.environ["PATH"],
        "JAVA_BINARIES": "",
        "PROJECT_KEY": "example",
        "COMMIT_SHA": "1" * 40,
        "DEVARD_REPORT_SHA256": ""
        if case in {"untrusted", "user-build"}
        else hashlib.sha256(b"report").hexdigest(),
    }
    result = subprocess.run(
        ["sh", "-c", stub + script], cwd=tmp_path, env=env, capture_output=True, timeout=5
    )
    assert (tmp_path / "build-ran").exists() == (case == "user-build")
    args = tmp_path / "arguments"
    if case in {"tampered", "build"}:
        assert result.returncode != 0 and not args.exists()
    else:
        assert result.returncode == 0, result.stderr
        assert (
            "-Dsonar.externalIssuesReportPaths=private/devard-issues.json" in args.read_text()
        ) == (case == "valid")
