import hashlib
import io
import json
import os
import subprocess
import sys
import urllib.error
import zipfile
from datetime import datetime, timedelta, timezone

import pytest

from services.runner import runtime
from services.runner.runtime import READ_REPORT


def read_report(path, limit=16):
    return subprocess.run(
        [sys.executable, "-c", READ_REPORT, str(path), str(limit)],
        capture_output=True,
        timeout=5,
    )


def test_report_collection_accepts_bounded_regular_file(tmp_path):
    path = tmp_path / "report.json"
    path.write_bytes(b'{"results":[]}')
    result = read_report(path)
    assert result.returncode == 0
    assert result.stdout == path.read_bytes()


def test_report_collection_rejects_symlink_large_file_and_fifo(tmp_path):
    path = tmp_path / "report.json"
    path.write_bytes(b"sensitive content outside allowed size")
    link = tmp_path / "link"
    link.symlink_to(path)
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    for invalid in (path, link, fifo):
        result = read_report(invalid)
        assert result.returncode != 0
        assert result.stdout == b""


@pytest.mark.parametrize(
    ("failure", "diagnostic"),
    [
        (400, "report_rejected"), (503, "report_upload_failed"),
        ("truncated", "report_invalid_json"), ("missing", "report_preparation_failed"),
        ("legacy", None), (None, None),
    ],
)
def test_exit_survives_report_failures_and_never_exports_text(tmp_path, monkeypatch, failure, diagnostic):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("Dockerfile", "FROM scratch\n")
    files = {"input": archive.getvalue(), "rules": b"config"}
    job = {
        "attempt_id": "fixture", "scanner": "checkov",
        "archive_sha256": hashlib.sha256(files["input"]).hexdigest(),
        "hard_deadline": (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat(),
        "profile": {
            "rules_sha256": hashlib.sha256(files["rules"]).hexdigest(),
            "id": "checkov-builtin-iac-v2", "scanner_version": "1.0.0",
        },
    }
    if failure != "legacy":
        job["report_diagnostics"] = True

    class Client:
        def download(self, name, path, limit):
            path.write_bytes(files[name])

        def call(self, suffix, payload):
            assert suffix == "heartbeat"

        def report(self, data):
            if failure:
                raise urllib.error.HTTPError("fixture", 400 if failure == "legacy" else failure, "PRIVATE", {}, None)

    def command(args):
        if args[0] == "run":
            return b""
        if args[0] == "inspect":
            return b'[{"State":{"Running":true}}]'
        if args[-1] == "/output/exit-code.json":
            return b'{"exit_code":0}'
        if args[-1] == "/output/report.json":
            if failure == "missing":
                raise subprocess.CalledProcessError(1, "PRIVATE")
            return b'{"PRIVATE"' if failure == "truncated" else b"[]"
        raise AssertionError("unexpected command")

    monkeypatch.setattr(runtime, "build_argv", lambda *args: ["run"])
    monkeypatch.setattr(runtime, "command", command)
    monkeypatch.setattr(runtime.subprocess, "run", lambda *args, **kwargs: None)
    result = runtime.Runtime(tmp_path, "fixture").execute(job, Client())
    assert result == {
        "outcome": "failed" if failure else "completed", "exit_code": 0,
        **({"report_issue": diagnostic} if diagnostic else {}),
    }
    assert "PRIVATE" not in json.dumps(result)
    assert not (tmp_path / "fixture").exists()


@pytest.mark.parametrize("bad", [False, 1000, "1", None, -1024])
def test_invalid_report_marker_is_not_an_exit_code(bad):
    delivery = runtime.ReportDelivery({}, None)
    with pytest.raises(RuntimeError):
        delivery.exited(bad)
    assert delivery.exit_code is None
