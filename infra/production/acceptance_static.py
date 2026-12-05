"""Real clean/vulnerable API acceptance on a disposable starter installation.

Run only on a dedicated acceptance host: this creates source snapshots and runs
in the bootstrap project. It reads the bootstrap login privately, never prints
credentials, and never reads runner tokens.
"""

import argparse
import io
import json
import time
import uuid
import zipfile
from pathlib import Path

import requests

ENGINES = {"semgrep", "gitleaks", "syft", "grype", "trivy", "osv", "checkov", "codeql"}


def fixture(vulnerable):
    package = {"name": "starter-acceptance", "version": "1.0.0"}
    packages = {"": package.copy()}
    if vulnerable:
        package["dependencies"] = {"lodash": "4.17.20"}
        packages = {
            "": package.copy(),
            "node_modules/lodash": {
                "version": "4.17.20",
                "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
                "license": "MIT",
            },
        }
    lock = {"name": package["name"], "version": "1.0.0", "lockfileVersion": 3, "packages": packages}
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as out:
        out.writestr(
            "Dockerfile",
            'FROM python:3.12-slim\nWORKDIR /app\nUSER 65534\nHEALTHCHECK CMD ["python", "-V"]\nCMD ["python", "-V"]\n',
        )
        out.writestr("package.json", json.dumps(package))
        out.writestr("package-lock.json", json.dumps(lock))
        out.writestr("demo.py", 'print("starter acceptance")\n')
    return archive.getvalue()


def verify(state, ca):
    account = dict(
        line.split(": ", 1)
        for line in (state / "initial-access.txt").read_text().splitlines()
        if ": " in line
    )
    base = account["URL"]
    session = requests.Session()
    session.trust_env = False
    session.verify = str(ca)
    session.headers["Origin"] = base

    def request(method, path, **kwargs):
        response = session.request(method, base + path, timeout=30, **kwargs)
        response.raise_for_status()
        return response

    session.headers["X-CSRFToken"] = request("GET", "/api/v1/session").json()["csrf_token"]
    response = request(
        "POST",
        "/api/v1/session/login",
        json={"username": account["Login"], "password": account["Password"]},
    )
    session.headers["X-CSRFToken"] = response.json()["csrf_token"]
    project = json.loads((state / "installation.json").read_text())["project"]
    results = []
    try:
        for vulnerable in (True, False):
            snapshot = request(
                "POST",
                f"/api/v1/projects/{project}/snapshots",
                files={"archive": ("source.zip", fixture(vulnerable), "application/zip")},
            ).json()["id"]
            run = request(
                "POST",
                f"/api/v1/projects/{project}/scan-runs",
                json={"snapshot_id": snapshot},
                headers={"Idempotency-Key": str(uuid.uuid4())},
            ).json()["id"]
            deadline = time.monotonic() + 1200
            while time.monotonic() < deadline:
                value = request("GET", "/api/v1/scan-runs/" + run).json()
                if value["status"] in {"completed", "partial", "failed", "cancelled", "timed_out"}:
                    break
                time.sleep(2)
            jobs = request("GET", "/api/v1/scan-runs/" + run + "/jobs").json()["results"]
            row = {
                "case": "vulnerable" if vulnerable else "clean",
                "run": run,
                "status": value["status"],
                "jobs": [
                    {k: job.get(k) for k in ("scanner", "status", "coverage", "diagnostic_code")}
                    for job in jobs
                ],
            }
            print(json.dumps(row), flush=True)
            if (
                value["status"] != "completed"
                or {j["scanner"] for j in jobs} != ENGINES
                or not all(j["status"] == "succeeded" and j["coverage"] == "complete" for j in jobs)
            ):
                raise RuntimeError(
                    "Static coverage incomplete; see the sanitized job summary above"
                )
            gate = request("POST", "/api/v1/gates/evaluate", json={"run_id": run}).json()["status"]
            if gate != ("fail" if vulnerable else "pass"):
                raise RuntimeError("Unexpected Gate decision: " + gate)
            row["gate"] = gate
            results.append(row)
    finally:
        request("POST", "/api/v1/session/logout", json={})
    print(json.dumps({"https_login_logout": "passed", "runs": results}), flush=True)
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--ca", type=Path, required=True)
    args = parser.parse_args()
    verify(args.state, args.ca)
