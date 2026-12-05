"""Operator-only engine smoke tests on a disposable installation, not target approval."""

import argparse
import json
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path


def sonar():
    from infra.production.starter_sonar import basic
    from infra.production.starter_sonar import sonar as request
    from services.sonar.__main__ import api_config, scanner
    from services.sonar.languages import PROFILE

    home = Path.home() / "sonar"
    config = json.loads((home / "worker.json").read_text())
    api_config(config)
    job = {
        key: config[key]
        for key in ("image", "project_id", "server_ref", "report_origin", "project_key")
    }
    revision = uuid.uuid4().hex + "0" * 8
    job.update(
        id=str(uuid.uuid4()),
        profile=PROFILE,
        commit_sha=revision,
        deadline=(datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
    )
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp)
        (source / "demo.py").write_text("def add(a, b):\n    return a + b\n")
        task = scanner(config, job, source, lambda: None)
    admin = json.loads((home / "admin.json").read_text())
    auth = basic("admin", admin["password"])
    for _ in range(120):
        result = request("/api/ce/task?id=" + task, auth)["task"]
        if result["status"] not in {"PENDING", "IN_PROGRESS"}:
            break
        time.sleep(2)
    if result["status"] != "SUCCESS":
        raise RuntimeError("Sonar analysis did not succeed: " + result["status"])
    analyses = request("/api/project_analyses/search?project=" + config["project_key"], auth)[
        "analyses"
    ]
    if not any(
        row.get("revision") == revision and row["key"] == result["analysisId"] for row in analyses
    ):
        raise RuntimeError("Sonar analysis revision mismatch")
    print(json.dumps({"scanner": "sonar", "status": "SUCCESS", "exact_revision": True}), flush=True)


def dast():
    from services.codeql.runtime import IMAGE
    from services.containers import process
    from services.dast.runtime import scan

    profiles = json.loads((Path.home() / "dast-profiles.json").read_text())["scanners"]
    network = "appsec-dast-acceptance-" + uuid.uuid4().hex[:12]
    target = "appsec-target"

    def command(*args):
        return process.run(["podman", *args], check=True, capture_output=True).stdout

    created = False
    command("network", "create", "--internal", network)
    try:
        command(
            "run",
            "-d",
            "--name",
            target,
            "--network",
            network,
            "--read-only",
            "--user=1000:1000",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--memory=128m",
            "--pids-limit=64",
            IMAGE,
            "python",
            "-m",
            "http.server",
            "8080",
        )
        created = True
        for engine in ("zap", "nuclei", "nikto"):
            profile = {
                **profiles[engine],
                "mode": "active" if engine == "nikto" else "baseline",
                "max_rps": 5,
                "timeout_seconds": 60 if engine == "nikto" else 300,
            }
            lease = {
                "run_id": str(uuid.uuid4()),
                "origin": "http://appsec-target:8080",
                "network": network,
                "target_container": target,
                "scanner": engine,
                "profile": profile,
                "openapi": {"openapi": "3.0.0", "paths": {"/": {"get": {}}}},
            }
            result = scan(lease)
            row = {
                "scanner": engine,
                "status": result.get("status"),
                "diagnostic_code": result.get("diagnostic_code"),
                "findings": len(result.get("results", [])),
            }
            print(json.dumps(row), flush=True)
            allowed = {"completed", "partial"} if engine == "nikto" else {"completed"}
            if row["status"] not in allowed:
                raise RuntimeError("Engine smoke failed: " + engine)
    finally:
        if created:
            process.run(["podman", "rm", "-f", target], capture_output=True)
        process.run(["podman", "network", "rm", network], capture_output=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", choices=["sonar", "dast"])
    args = parser.parse_args()
    {"sonar": sonar, "dast": dast}[args.engine]()
