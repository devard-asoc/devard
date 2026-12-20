"""Dedicated Linux DAST worker; registered project identity, fixed approved profiles."""

import argparse
import http.client
import json
import os
import signal
import stat
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from .runtime import BoundaryError, scan


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class API:
    def __init__(self, base, service="dast"):
        if service not in {"dast", "environments", "runner"}:
            raise ValueError("Invalid internal service")
        parsed = urlsplit(base)
        if parsed.scheme != "https" and not (
            parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "::1"}
        ):
            raise ValueError("HTTPS API or explicit loopback tunnel required")
        if (
            parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.path not in {"", "/"}
        ):
            raise ValueError("Invalid API origin")
        self.base = base.rstrip("/") + "/api/v1/internal/" + service + "/"
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def call(self, path, data, token):
        # Leasing is not retried: a lost response must not assign a second active job.
        attempts = 4 if path.endswith(("/state", "/complete")) else 1
        for attempt in range(attempts):
            try:
                return self.once(path, data, token)
            except urllib.error.HTTPError as exc:
                if exc.code < 500 or attempt + 1 == attempts:
                    raise
            except (OSError, urllib.error.URLError, http.client.HTTPException) as exc:
                if attempt + 1 == attempts:
                    raise OSError("Control plane unavailable") from exc
            time.sleep(1)

    def download(self, path, destination, token):
        request = urllib.request.Request(
            self.base + path, headers={"Authorization": "Bearer " + token}
        )
        with self.opener.open(request, timeout=60) as response, destination.open("xb") as output:
            total = 0
            while block := response.read(65536):
                total += len(block)
                if total > 250 * 1024 * 1024:
                    raise ValueError("source_archive_invalid")
                output.write(block)
        destination.chmod(0o600)

    def once(self, path, data, token):
        request = urllib.request.Request(
            self.base + path,
            data=json.dumps(data).encode(),
            method="POST",
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + token},
        )
        with self.opener.open(request, timeout=15) as response:
            if response.status == 204:
                return None
            raw = response.read(2 * 1024 * 1024 + 1)
            if len(raw) > 2 * 1024 * 1024:
                raise ValueError("Oversized API response")
            return json.loads(raw)


def identity(path):
    info = path.stat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077 or info.st_size > 8192:
        raise ValueError("Private identity file required")
    data = json.loads(path.read_text())
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("token"), str)
        or not data["token"].startswith("asoc_runner_")
        or not isinstance(data.get("scanners"), list)
        or not set(data["scanners"]) <= {"nuclei", "zap", "nikto"}
    ):
        raise ValueError("Invalid DAST identity")
    return data


def process(api, principal):
    lease = api.call(
        "lease",
        {
            "scanners": principal["scanners"],
            "capabilities": [
                "stateful_workflow_v1",
                "api_auth_workflow_v1",
                "environment_gateway_v1",
                "external_deployment_attestation_v1",
            ],
        },
        principal["token"],
    )
    if lease is None:
        return False
    run = lease["run_id"]
    token = lease["capability"]

    def check():
        result = api.call("runs/" + run + "/state", {}, token)
        if result["status"] != "running":
            raise RuntimeError("Scan no longer active")

    try:
        check()
        result = scan(lease, check)
        check()
        api.call("runs/" + run + "/complete", result, token)
        print("DAST " + run + " " + result["status"], flush=True)
    except (OSError, ValueError, RuntimeError, urllib.error.HTTPError) as exc:
        # No URL, authorization value, raw request, command output or report logging.
        try:
            api.call(
                "runs/" + run + "/complete",
                {
                    "status": "failed",
                    "diagnostic_code": "runtime_httperror"
                    if isinstance(exc, urllib.error.HTTPError)
                    else "runtime_valueerror"
                    if isinstance(exc, ValueError)
                    else "runtime_runtimeerror"
                    if isinstance(exc, RuntimeError)
                    else "runtime_oserror",
                    "results": [],
                },
                token,
            )
        except Exception:
            pass
        code = (
            str(exc)
            if isinstance(exc, BoundaryError)
            and str(exc)
            in {
                "out_of_scope_report",
                "scanner_image_changed",
                "finding_limit",
                "network_not_internal",
                "runtime_unavailable",
                "scanner_profile_invalid",
                "invalid_scenario",
                "network_not_approved",
                "report_missing",
                "healthcheck_timeout",
                "invalid_rate_limit",
                "healthcheck_failed",
                "scanner_rules_changed",
                "report_invalid",
                "scanner_timeout",
                "unknown_severity",
                "target_boundary_changed",
                "report_size_limit",
                "scanner_engine_changed",
                "auth_identity_lost",
                "healthcheck_no_response",
                "runtime_output_limit",
                "deployment_changed",
                "auth_profile_invalid",
                "unsupported_origin",
                "empty_workflow",
                "scanner_failed",
                "url_limit",
                "unexpected_network_peer",
            }
            else type(exc).__name__
        )
        print("DAST " + run + " interrupted: " + code, flush=True)
    return True


def process_environment(api, principal):
    from .environments import execute

    lease = api.call(
        "lease",
        {
            "capabilities": [
                "env_onboarding_v1",
                "environment_gateway_v1",
                "source_build_v1",
                "external_deployment_attestation_v1",
            ]
        },
        principal["token"],
    )
    if lease is None:
        return False
    operation = lease["operation_id"]
    capability = lease["capability"]

    def check():
        result = api.call("operations/" + operation + "/state", {}, capability)
        if result["status"] != "running":
            raise RuntimeError("Environment operation no longer active")

    check()
    result = execute(
        lease, check, lambda path, destination: api.download(path, destination, capability)
    )
    check()
    try:
        api.call("operations/" + operation + "/complete", result, capability)
    except urllib.error.HTTPError as error:
        if (
            error.code != 400
            or lease.get("kind") != "attest_deployment"
            or result.get("status") != "completed"
        ):
            raise
        # A rejected observation must not leave the operation running until expiry.
        # Preserve the real probe checks, but record that its evidence was not accepted.
        result = {
            "status": "failed",
            "checks": [
                {"kind": "application", "status": "failed", "code": "deployment_evidence_rejected"}
                if item["kind"] == "application"
                else item
                for item in result["checks"]
            ],
        }
        api.call("operations/" + operation + "/complete", result, capability)
    print("Environment " + operation + " " + result["status"], flush=True)
    return True


def main():
    def stop_worker(signum, frame):
        # Unwind runtime finally blocks so a service restart removes its own scan/probe.
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, stop_worker)
    parser = argparse.ArgumentParser()
    parser.add_argument("--api", required=True)
    parser.add_argument("--identity", type=Path, required=True)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    api = API(args.api)
    environment_api = API(args.api, "environments")
    connection_api = API(args.api, "runner")
    while True:
        try:
            principal = identity(args.identity)
            # Report presence without asking for work while awaiting independent approval.
            state = connection_api.call("connection", {}, principal["token"])
            if not isinstance(state, dict) or state.get("ready") is not True:
                if args.once:
                    return
                time.sleep(10)
                continue
            try:
                worked = process_environment(environment_api, principal)
            except urllib.error.HTTPError as error:
                if error.code != 404:
                    raise
                worked = False
            if not worked:
                worked = process(api, principal)
        except (OSError, ValueError, urllib.error.HTTPError):
            worked = False
        if args.once:
            return
        time.sleep(1 if worked else 3)


if __name__ == "__main__":
    main()
