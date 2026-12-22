import argparse
import fcntl
import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

from .databases import database_path
from .runtime import Runtime, preflight


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class API:
    def __init__(self, base, token, attempt=None):
        self.base = base.rstrip("/") + "/api/v1/internal/runner/"
        self.token, self.attempt = token, attempt

    def request(self, suffix, data=None, content_type="application/json", method=None):
        url = self.base + (f"attempts/{self.attempt}/" if self.attempt else "") + suffix
        if isinstance(data, dict):
            data = json.dumps(data).encode()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        return opener.open(
            urllib.request.Request(
                url,
                data=data,
                headers={"Authorization": "Bearer " + self.token, "Content-Type": content_type},
                method=method,
            ),
            timeout=20,
        )

    def call(self, suffix, payload):
        with self.request(suffix, payload) as response:
            content = response.read()
            return json.loads(content) if content else None

    def download(self, suffix, destination, limit):
        with self.request(suffix) as response, destination.open("xb") as output:
            size = 0
            while chunk := response.read(65536):
                size += len(chunk)
                if size > limit:
                    raise RuntimeError("Download size limit")
                output.write(chunk)

    def report(self, data):
        with self.request("report", data, "application/octet-stream", "PUT") as response:
            return json.load(response)


def credentials(profiles):
    raw = os.environ.get("APPSEC_RUNNER_IDENTITIES_JSON")
    if raw:
        try:
            values = json.loads(raw)
            if not isinstance(values, list) or not 1 <= len(values) <= 1000:
                raise ValueError()
            result = []
            for value in values:
                if not isinstance(value, dict) or set(value) != {"id", "token", "scanners"}:
                    raise ValueError()
                if (
                    not isinstance(value["token"], str)
                    or not value["token"].startswith("asoc_runner_")
                    or len(value["token"]) != 55
                ):
                    raise ValueError()
                if (
                    not isinstance(value["id"], str)
                    or not isinstance(value["scanners"], list)
                    or not value["scanners"]
                    or set(value["scanners"]) - set(profiles)
                ):
                    raise ValueError()
                uuid.UUID(value["id"])
                if not re.fullmatch(r"asoc_runner_[A-Za-z0-9_-]{43}", value["token"]) or len(
                    set(value["scanners"])
                ) != len(value["scanners"]):
                    raise ValueError()
                result.append(value)
            return result
        except (ValueError, TypeError, KeyError):
            raise SystemExit("Invalid runner identity configuration") from None
    token = os.environ.get("APPSEC_RUNNER_TOKEN")
    if not token:
        raise SystemExit("Enroll a project runner identity first")
    # This transitional token works only if the API explicitly permits legacy
    # bootstrap, and never leases a project which has an enrollment record.
    return [{"id": "legacy-bootstrap", "token": token, "scanners": list(profiles)}]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--api", required=True)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--runner-id", default="local-linux-runner")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    url = urllib.parse.urlparse(args.api)
    if url.scheme != "https" and not (
        url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1")
    ):
        raise SystemExit("Use HTTPS for remote control plane")
    profile = json.loads(args.profile.read_text())
    profiles = {"semgrep": profile, **profile.get("additional_scanners", {})}
    if set(profiles) - {"semgrep", "gitleaks", "syft", "grype", "trivy", "osv", "checkov", "codeql"}:
        raise SystemExit("Unsupported scanner allowlist")
    for allowed in profiles.values():
        preflight(allowed)
    args.workspace.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (args.workspace / ".runner.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        owner = hashlib.sha256(args.runner_id.encode()).hexdigest()[:20]
        runtime = Runtime(args.workspace / "jobs", owner)
        runtime.reap(startup=True)
        identities = credentials(profiles)
        position = 0
        unavailable = set()
        while True:
            runtime.reap()
            job = None
            for offset in range(len(identities)):
                index = (position + offset) % len(identities)
                identity = identities[index]
                api = API(args.api, identity["token"])
                try:
                    if identity["id"] != "legacy-bootstrap" and not api.call("connection", {}).get("ready"):
                        continue
                    job = api.call(
                        "lease", {"runner_id": args.runner_id, "scanners": identity["scanners"]}
                    )
                except urllib.error.HTTPError as exc:
                    if exc.code not in {401, 403}:
                        raise RuntimeError("Lease transport failed") from None
                    if identity["id"] not in unavailable:
                        print("Runner identity rejected; update enrollment credentials", flush=True)
                        unavailable.add(identity["id"])
                    continue
                if job:
                    position = (index + 1) % len(identities)
                    break
            if job:
                attempt_api = API(args.api, job["capability"], job["attempt_id"])
                if any(
                    job["profile"].get(k) != profiles.get(job.get("scanner", "semgrep"), {}).get(k)
                    for k in ("image", "rules_sha256", "scanner_version", "platform")
                ):
                    attempt_api.call("finalize", {"outcome": "failed", "exit_code": None})
                    raise RuntimeError("Job profile differs from runner allowlist")
                if job.get("scanner") in {"grype", "trivy", "osv"}:
                    try:
                        job["database_path"] = database_path(
                            args.profile, job["scanner"], profiles[job["scanner"]], job["profile"]
                        )
                    except (OSError, KeyError, AttributeError, TypeError, ValueError, RuntimeError):
                        attempt_api.call("finalize", {"outcome": "failed", "exit_code": None})
                        raise RuntimeError("Database differs from runner allowlist") from None
                if job.get("scanner") == "codeql":
                    job["bundle_path"] = profiles["codeql"]["bundle_path"]
                try:
                    outcome = runtime.execute(job, attempt_api)
                except Exception:
                    # Never log raw exceptions: transport/scanner messages can contain source/secrets.
                    outcome = {"outcome": "failed", "exit_code": None}
                    print(
                        "Attempt execution failed; structured diagnostic: runner_error", flush=True
                    )
                try:
                    attempt_api.call("finalize", outcome)
                except urllib.error.HTTPError as exc:
                    if exc.code not in {401, 403, 409}:
                        raise RuntimeError("Finalize transport failed") from None
            if args.once:
                return
            time.sleep(3)


if __name__ == "__main__":
    main()
