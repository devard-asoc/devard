"""Isolated Linux OCI executor. No engine access from the control plane."""

import hashlib
import json
import os
import platform
import shutil
import time
import urllib.error
import zipfile
from datetime import datetime
from pathlib import Path

from apps.api.core.archive import inspect_zip
from apps.api.core.scan_options import exclusions, selected_rules
from scanners.adapters.semgrep.languages import supported as semgrep_source
from scanners.adapters.semgrep.parser import MAX_REPORT, RULES
from services.containers import process as subprocess

_REPORT_FORMAT_ERRORS = {
    "report_too_large": "report_too_large",
    "checkov_scan_incomplete": "report_incomplete",
    "incomplete_check_list": "report_incomplete",
    "unknown_check_file": "report_unknown_file",
}


class ReportDelivery:
    """Keep a verified process exit separate from later handling of the report."""

    def __init__(self, job, api):
        self.api = api
        self.supported = job.get("report_diagnostics") is True
        self.detailed = job.get("report_diagnostics_v2") is True
        self.exit_code = None
        self.stage = "prepare"

    def exited(self, code):
        if type(code) is not int or not -255 <= code <= 255:
            raise RuntimeError("Invalid scanner exit code")
        self.exit_code = code
        self.stage = "collect"

    def upload(self, data):
        self.stage = "upload"
        self.api.report(data)

    def _issue(self, error):
        if self.stage == "upload":
            if isinstance(error, urllib.error.HTTPError) and error.code in {400, 413, 422}:
                return f"report_rejected_{error.code}" if self.detailed else "report_rejected"
            return "report_upload_failed"
        if isinstance(error, json.JSONDecodeError):
            return "report_invalid_json"
        if self.detailed:
            if self.stage == "collect":
                return "report_collection_failed"
            if self.stage == "redact":
                return "report_redaction_failed"
            if self.stage == "format" and isinstance(error, (ValueError, KeyError, TypeError)):
                # Only translate exact internal reason codes. No files, command
                # arguments, HTTP bodies or exception details leave the runner.
                if type(error) is ValueError and len(error.args) == 1 and type(error.args[0]) is str:
                    return _REPORT_FORMAT_ERRORS.get(error.args[0], "report_format_invalid")
                return "report_format_invalid"
            if self.stage == "package":
                return "report_packaging_failed"
        return "report_preparation_failed"

    def failure(self, error):
        # Old APIs require exactly two fields. Never transmit exceptions or raw output.
        outcome = {"outcome": "failed", "exit_code": self.exit_code}
        if self.supported:
            outcome["report_issue"] = self._issue(error)
        return outcome


def command(args, **kwargs):
    return subprocess.run(
        ["podman", *args],
        check=True,
        timeout=30,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        **kwargs,
    ).stdout


def preflight(profile):
    if subprocess.engine() == "docker":
        if platform.system() != "Linux":
            raise RuntimeError("Docker executor requires Linux")
        info = json.loads(command(["info", "--format", "{{json .}} "]))
        if (
            info.get("OSType") != "linux"
            or info.get("CgroupVersion") != "2"
            or not all(info.get(k) for k in ("MemoryLimit", "CpuCfsQuota", "PidsLimit"))
            or not any("seccomp" in s for s in info.get("SecurityOptions", []))
        ):
            raise RuntimeError("Docker requires cgroup v2, seccomp and CPU/memory/PID limits")
        subprocess.watchdog_ready()
    else:
        if platform.system() != "Linux" or os.geteuid() == 0:
            raise RuntimeError("Runner requires non-root Linux host")
        info = json.loads(command(["info", "--format", "json"]))
        host = info["host"]
        if not host["security"]["rootless"] or host["cgroupVersion"] != "v2":
            raise RuntimeError("Rootless cgroup v2 runtime required")
        if not host["security"].get("seccompEnabled"):
            raise RuntimeError("Runtime seccomp enforcement required")
        if not {"cpu", "memory", "pids"} <= set(host.get("cgroupControllers", [])):
            raise RuntimeError("Delegated CPU/memory/PID controllers required")
        if b"--timeout" not in command(["run", "--help"]):
            raise RuntimeError("Runtime-enforced timeout unavailable")
    image = json.loads(command(["image", "inspect", profile["image"]]))[0]
    actual = image["Os"] + "/" + image["Architecture"]
    if actual != profile["platform"]:
        raise RuntimeError("Image architecture mismatch")
    if profile["image"].split("@", 1)[1] not in [
        x.split("@")[-1] for x in image.get("RepoDigests", [])
    ]:
        raise RuntimeError("Image digest mismatch")


# Keep the bounded output tmpfs mounted until the runner collects the report.
# No shell, no source execution: only the trusted scanner argv is launched.
COLLECT_WRAPPER = """import json,os,subprocess,sys,time
result=subprocess.run(sys.argv[1:],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
with open('/output/exit-code.tmp','w') as output: json.dump({'exit_code':result.returncode},output)
os.replace('/output/exit-code.tmp','/output/exit-code.json')
time.sleep(1000)
"""

READ_REPORT = """import os,stat,sys
fd=os.open(sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
with os.fdopen(fd,'rb') as source:
    info=os.fstat(source.fileno())
    limit=int(sys.argv[2])
    if not stat.S_ISREG(info.st_mode) or info.st_size>limit:
        raise ValueError('Invalid report file')
    raw=source.read(limit+1)
    if len(raw)>limit:
        raise ValueError('Report size exceeded')
    sys.stdout.buffer.write(raw)
"""


COLLECT_SHELL = """gitleaks "$@" >/dev/null 2>&1; code=$?; printf '{"exit_code":%s}' "$code" > /output/exit-code.tmp; mv /output/exit-code.tmp /output/exit-code.json; sleep 1000"""


def build_argv(job, workspace, owner):
    scanner = job.get("scanner", "semgrep")
    if scanner not in {"semgrep", "gitleaks", "syft", "grype", "trivy", "osv", "checkov"}:
        raise RuntimeError("Unsupported scanner")
    rules_name = "rules.toml" if scanner == "gitleaks" else "rules.yaml"
    remaining = int(datetime.fromisoformat(job["hard_deadline"]).timestamp() - time.time())
    if remaining < 1:
        raise RuntimeError("Expired job")
    name = "appsec-" + job["attempt_id"]
    base = [
        "run",
        "--detach",
        "--pull=never",
        "--name",
        name,
        "--label",
        "appsec.owner=" + owner,
        "--label",
        "appsec.attempt=" + job["attempt_id"],
        "--label",
        "appsec.deadline=" + job["hard_deadline"],
        "--timeout",
        str(remaining),
        "--stop-timeout",
        "1",
        "--network=none",
        "--http-proxy=false",
        "--read-only",
        "--read-only-tmpfs=false",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user=1000:1000",
        "--pids-limit=128",
        "--memory=1024m",
        "--memory-swap=1024m",
        "--cpus=1",
        "--log-driver=none",
        "--shm-size=16m",
        "--tmpfs",
        "/tmp:rw,size=256m,mode=1777,noexec,nosuid,nodev",
        "--tmpfs",
        "/output:rw,size=24m,mode=1777,noexec,nosuid,nodev",
        "--volume",
        str(workspace / "input") + ":/input:ro,Z",
        "--volume",
        str(workspace / rules_name) + ":/" + rules_name + ":ro,Z",
        "--workdir=/tmp",
        "--env=HOME=/tmp",
        "--env=SEMGREP_SEND_METRICS=off",
        "--env=SEMGREP_ENABLE_VERSION_CHECK=0",
    ]
    if scanner in {"osv", "checkov"}:
        from scanners.adapters.source_runtime import argv

        return argv(base, job, workspace)
    if scanner == "trivy":
        from scanners.adapters.trivy.runtime import add_argv

        return add_argv(base, job)
    if scanner in {"syft", "grype"}:
        wrapper = (
            "/"
            + scanner
            + ' "$@" >/dev/null 2>&1; code=$?; printf \'{"exit_code":%s}\' "$code" > /output/exit-code.tmp; /busybox/mv /output/exit-code.tmp /output/exit-code.json; /busybox/sleep 1000'
        )
        if scanner == "syft":
            wrapper = '/syft "$@" >/dev/null 2>/output/diagnostics.log; code=$?; if [ -s /output/diagnostics.log ]; then diagnostic=true; else diagnostic=false; fi; printf \'{"exit_code":%s,"diagnostics_present":%s}\' "$code" "$diagnostic" > /output/exit-code.tmp; /busybox/mv /output/exit-code.tmp /output/exit-code.json; /busybox/sleep 1000'
        args = (
            [
                "dir:/input",
                "--config=/rules.yaml",
                "-o",
                "cyclonedx-json=/output/report.json",
                "--source-name=zip-snapshot",
                "--source-version=" + job["archive_sha256"],
            ]
            if scanner == "syft"
            else [
                "sbom:/input/sbom.json",
                "--config=/rules.yaml",
                "-o",
                "json",
                "--file=/output/report.json",
                "-q",
            ]
        )
        if scanner == "grype":
            base += [
                "--volume",
                str(job["database_path"]) + ":/db:ro,Z",
                "--env=GRYPE_DB_CACHE_DIR=/db",
                "--env=GRYPE_DB_AUTO_UPDATE=false",
                "--env=GRYPE_CHECK_FOR_APP_UPDATE=false",
            ]
        return base + [
            "--entrypoint=/busybox/sh",
            job["profile"]["image"],
            "-c",
            wrapper,
            "appsec-collector",
            *args,
        ]
    if scanner == "gitleaks":
        return base + [
            "--entrypoint=/bin/sh",
            job["profile"]["image"],
            "-c",
            COLLECT_SHELL,
            "appsec-collector",
            "dir",
            "/input",
            "--config=/rules.toml",
            "--no-banner",
            "--no-color",
            "--log-level=error",
            "--report-format=json",
            "--report-path=/output/report.json",
            "--gitleaks-ignore-path=/dev/null",
            "--ignore-gitleaks-allow",
            "--max-archive-depth=16"
            if job["profile"].get("id") == "gitleaks-dir-deep-v2"
            else "--max-archive-depth=0",
            "--max-decode-depth=8"
            if job["profile"].get("id") == "gitleaks-dir-deep-v2"
            else "--max-decode-depth=0",
            "--max-target-megabytes=0",
            "--timeout=240",
            "--exit-code=10",
        ]
    excluded_rules = []
    if "semgrep_rules" in job["profile"]:
        enabled = selected_rules(job["profile"]["semgrep_rules"])
        excluded_rules = sorted(set(RULES).difference(enabled))
    return base + [
        "--entrypoint=python3",
        job["profile"]["image"],
        "-c",
        COLLECT_WRAPPER,
        "semgrep",
        "scan",
        "--oss-only",
        "--config=/rules.yaml",
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "--disable-nosem",
        "--max-target-bytes=0",
        "--jobs=1",
        "--timeout=30",
        "--json",
        "--output=/output/report.json",
        *["--exclude-rule=" + rule for rule in excluded_rules],
        *["--exclude=" + path for path in exclusions(job["profile"].get("excluded_paths", []))],
        "/input",
    ]


def prepare(archive, workspace, scanner=None):
    manifest = inspect_zip(archive)
    destination = workspace / "input"
    destination.mkdir(mode=0o755)
    destination.chmod(0o755)
    if scanner == "semgrep":
        # An explicit empty ignore file suppresses the engine's default skip list.
        # Only operator-approved exclusions are appended to the CLI invocation.
        (destination / ".semgrepignore").touch(mode=0o444)
        (destination / ".semgrepignore").chmod(0o444)
    import unicodedata

    with zipfile.ZipFile(archive) as source:
        names = {unicodedata.normalize("NFC", item.filename): item for item in source.infolist()}
        for entry in manifest:
            if scanner == "semgrep" and not semgrep_source(entry["path"]):
                continue
            target = destination / entry["path"]
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            # A private service umask must not hide staged input from the mapped
            # scanner UID. Only this job's read-only input tree is made traversable.
            parent = target.parent
            while parent != destination:
                parent.chmod(0o755)
                parent = parent.parent
            with source.open(names[entry["path"]]) as src, target.open("xb") as dst:
                shutil.copyfileobj(src, dst, length=65536)
            target.chmod(0o444)
    return manifest


class Runtime:
    def __init__(self, root, owner):
        self.root = root.resolve()
        self.owner = owner
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)

    def reap(self, startup=False):
        containers = json.loads(
            command(
                ["ps", "--all", "--filter", "label=appsec.owner=" + self.owner, "--format=json"]
            )
        )
        for container in containers:
            labels = container.get("Labels", {})
            deadline = datetime.fromisoformat(labels["appsec.deadline"]).timestamp()
            if startup or deadline <= time.time():
                command(["rm", "--force", container["Id"]])
        if startup:
            for path in self.root.iterdir():
                if path.is_dir() and not path.is_symlink():
                    shutil.rmtree(path)

    def execute(self, job, api):
        workspace = self.root / job["attempt_id"]
        workspace.mkdir(mode=0o755)
        workspace.chmod(0o755)
        # Parent root must permit UID-mapped scanner to traverse the input bind mount.
        name = "appsec-" + job["attempt_id"]
        delivery = ReportDelivery(job, api)
        try:
            if job.get("scanner") == "codeql":
                from services.codeql.api_runtime import execute

                return execute(job, api, workspace, self.owner, command, delivery)
            inventory = job.get("scanner") in {"syft", "grype", "trivy"}
            is_grype = job.get("scanner") in {"grype", "trivy"}
            is_trivy = job.get("scanner") == "trivy"
            if is_grype:
                (workspace / "input").mkdir(mode=0o755)
                (workspace / "input").chmod(0o755)
            archive = workspace / "input/sbom.json" if is_grype else workspace / "source.zip"
            api.download("input", archive, 250 * 1024 * 1024)
            if is_grype:
                archive.chmod(0o444)
            if hashlib.sha256(archive.read_bytes()).hexdigest() != job.get(
                "input_sha256", job["archive_sha256"]
            ):
                raise RuntimeError("Input checksum mismatch")
            manifest = (
                [] if is_grype else prepare(archive, workspace, job.get("scanner", "semgrep"))
            )
            is_secrets = job.get("scanner") == "gitleaks"
            rules = workspace / ("rules.toml" if is_secrets else "rules.yaml")
            api.download("rules", rules, 1024 * 1024)
            if hashlib.sha256(rules.read_bytes()).hexdigest() != job["profile"]["rules_sha256"]:
                raise RuntimeError("Rules checksum mismatch")
            rules.chmod(0o444)
            api.call("heartbeat", {"stage": "inputs_ready"})
            is_source_check = job.get("scanner") in {"osv", "checkov"}
            if is_source_check:
                from scanners.adapters import source_runtime
                from scanners.adapters.source_checks import report

                expanded = job["profile"].get("id", "").endswith("-v2")
                if not source_runtime.stage_inputs(job["scanner"], workspace, manifest, expanded):
                    checked = (
                        []
                        if expanded or job["profile"].get("parser_version") == "checkov-ci-v1"
                        else None
                    )
                    delivery.upload(report(job["scanner"], job["profile"], [], checked_files=checked))
                    return {"outcome": "completed", "exit_code": 0}
                go_resolution, go_failures = {}, {}
                if job["scanner"] == "osv":
                    source_runtime.database(job)
                    from scanners.adapters.go_resolution import resolve

                    go_resolution, go_failures = resolve(
                        workspace, job["profile"], lambda: api.call("heartbeat", {})
                    )
            if is_trivy:
                from scanners.adapters.trivy.runtime import database as trivy_database

                trivy_database(job["profile"], job["database_path"])
                api.call("heartbeat", {"stage": "database_ready"})
            elif is_grype:
                digest = hashlib.sha256()
                with (Path(job["database_path"]) / "6/vulnerability.db").open("rb") as database:
                    while chunk := database.read(1024 * 1024):
                        digest.update(chunk)
                if digest.hexdigest() != job["profile"]["database_sha256"]:
                    raise RuntimeError("Database checksum mismatch")
                api.call("heartbeat", {"stage": "database_ready"})
            command(build_argv(job, workspace.resolve(), self.owner))
            deadline = datetime.fromisoformat(job["hard_deadline"]).timestamp()
            while True:
                api.call("heartbeat", {"stage": "analyzing"})
                state = json.loads(command(["inspect", name]))[0]["State"]
                if not state["Running"]:
                    return {
                        "outcome": "timed_out" if state["ExitCode"] == -1 else "failed",
                        "exit_code": state["ExitCode"],
                    }
                try:
                    marker = json.loads(
                        command(
                            [
                                "exec",
                                name,
                                "/busybox/cat" if inventory and not is_trivy else "cat",
                                "/output/exit-code.json",
                            ]
                            if is_secrets or inventory or is_source_check
                            else [
                                "exec",
                                name,
                                "python3",
                                "-c",
                                "from pathlib import Path; print(Path('/output/exit-code.json').read_text())",
                            ]
                        )
                    )
                    delivery.exited(marker["exit_code"])
                    scanner_exit = delivery.exit_code
                    break
                except subprocess.CalledProcessError:
                    pass  # report is not ready yet
                if time.time() >= deadline:
                    command(["kill", name])
                    return {"outcome": "timed_out", "exit_code": None}
                self.reap()
                time.sleep(2)
            if is_source_check:
                empty_osv = (
                    job["scanner"] == "osv"
                    and job["profile"].get("id") == "osv-offline-lockfiles-v2"
                    and scanner_exit == 128
                )
                if scanner_exit not in (0, 1) and not empty_osv:
                    return {"outcome": "failed", "exit_code": scanner_exit}
                raw = command(["exec", name, "cat", "/output/report.json"])
                diagnostics = (
                    command(["exec", name, "cat", "/output/engine.log"])
                    if job["profile"].get("id") == "osv-offline-lockfiles-v2"
                    else b""
                )
                delivery.stage = "format"
                safe = source_runtime.collect(
                    job, raw, scanner_exit, diagnostics,
                    selected=workspace / "selected", go_resolution=go_resolution,
                )
                delivery.stage = "package"
                if job["scanner"] == "osv" and (go_resolution or go_failures):
                    data = json.loads(safe)
                    data["go_resolution"] = go_resolution
                    data["go_resolution_failures"] = go_failures
                    safe = json.dumps(data).encode()
                if job["scanner"] == "osv":
                    source_runtime.database(job)
                delivery.upload(safe)
                return {"outcome": "completed", "exit_code": scanner_exit}
            if inventory:
                if scanner_exit != 0:
                    return {"outcome": "failed", "exit_code": scanner_exit}
                report = command(
                    ["exec", name, "cat" if is_trivy else "/busybox/cat", "/output/report.json"]
                )
                delivery.stage = "format"
                if len(report) > MAX_REPORT:
                    raise ValueError("report_too_large")
                if job.get("scanner") == "syft":
                    document = json.loads(report)
                    properties = document.setdefault("metadata", {}).setdefault("properties", [])
                    properties[:] = [
                        p
                        for p in properties
                        if p.get("name") != "appsec:runtime:diagnostics-present"
                    ]
                    properties.append(
                        {
                            "name": "appsec:runtime:diagnostics-present",
                            "value": "true" if marker.get("diagnostics_present", True) else "false",
                        }
                    )
                    report = json.dumps(document).encode()
                if is_trivy:
                    from scanners.adapters.trivy.runtime import envelope

                    delivery.stage = "package"
                    trivy_database(job["profile"], job["database_path"])
                    report = envelope(report, archive.read_bytes(), job["profile"])
                delivery.upload(report)
                return {"outcome": "completed", "exit_code": 0}
            if is_secrets:
                if scanner_exit not in (0, 10):
                    return {"outcome": "failed", "exit_code": scanner_exit}
                from scanners.adapters.gitleaks.parser import redact

                raw = command(["exec", name, "cat", "/output/report.json"])
                delivery.stage = "redact"
                key = api.call("redaction-key", {})
                safe = redact(
                    raw,
                    {entry["path"] for entry in manifest},
                    key["key"],
                    key["key_id"],
                    job["profile"]["scanner_version"],
                )
                delivery.stage = "package"
                if bool(json.loads(safe)["findings"]) != (scanner_exit == 10):
                    raise RuntimeError("Scanner exit/report mismatch")
                del raw, key
                delivery.upload(safe)
                return {"outcome": "completed", "exit_code": scanner_exit}
            # Docker cp cannot reliably export files held only in the output tmpfs.
            report = command(
                ["exec", name, "python3", "-c", READ_REPORT, "/output/report.json", str(MAX_REPORT)]
            )
            delivery.upload(report)
            return {"outcome": "completed", "exit_code": scanner_exit}
        except Exception as error:
            if delivery.exit_code is None and delivery.stage != "upload":
                raise
            return delivery.failure(error)
        finally:
            subprocess.run(
                ["podman", "rm", "--force", name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
            )
            if job.get("scanner") == "codeql" and subprocess.engine() == "podman":
                subprocess.run(
                    ["podman", "unshare", "rm", "-rf", "--", str(workspace / "work")],
                    check=True,
                    timeout=60,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            shutil.rmtree(workspace, ignore_errors=True)
