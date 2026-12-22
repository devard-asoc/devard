"""Project-scoped worker for the dedicated Sonar server."""

import argparse
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import stat
import subprocess
import tarfile
import tempfile
import time
import unicodedata
import uuid
import zipfile
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

import requests

from apps.api.core.archive import inspect_zip
from services.sonar.languages import PROFILE, java_binary_root, supported
from services.sonar.policies import external_report

IMAGE = re.compile(r"sonarsource/sonar-scanner-cli@sha256:[a-f0-9]{64}")
REF = re.compile(r"[a-zA-Z0-9_-]{1,100}")
# Input contains validated source files; all scanner properties are operator-controlled.
SCRIPT = """
set -eu
for n in $(seq 1 60); do test ! -e /tmp/asoc-start || break; sleep 1; done
test -e /tmp/asoc-start
if test -n "$DEVARD_REPORT_SHA256"; then
  test ! -e /tmp/asoc-build.sh
elif test -f /tmp/asoc-build.sh; then
  env -u SONAR_TOKEN sh /tmp/asoc-build.sh || { touch /tmp/asoc-failed; sleep 15; exit 1; }
fi
printf '%s\n' '{"compilerOptions":{"allowJs":true,"noEmit":true},"include":["/input/**/*"]}' >/tmp/asoc-tsconfig.json
# For source-only Java projects the pinned CLI includes javac. Compile without
# annotation processors, build tools, dependency resolution or project classpath.
if test -z "$JAVA_BINARIES" && test "$(find /input -name '*.java' -type f | head -2 | wc -l)" -gt 1; then
  mkdir /tmp/asoc-bytecode
  if find /input -name '*.java' -type f -print0 | xargs -0 javac -J-Xmx768m -proc:none -implicit:none -encoding UTF-8 -sourcepath /input -classpath /tmp/asoc-bytecode -d /tmp/asoc-bytecode >/tmp/javac.log 2>&1; then
    JAVA_BINARIES=/tmp/asoc-bytecode
  fi
fi
set --
if test -f /tmp/asoc-coverage.xml; then set -- "-Dsonar.coverageReportPaths=/tmp/asoc-coverage.xml"; fi
if test -n "$JAVA_BINARIES"; then set -- "$@" "-Dsonar.java.binaries=$JAVA_BINARIES"; fi
if test -n "$DEVARD_REPORT_SHA256"; then
  echo "$DEVARD_REPORT_SHA256  /tmp/devard-issues.json" | sha256sum -c -
  set -- "$@" "-Dsonar.externalIssuesReportPaths=/tmp/devard-issues.json"
fi
timeout 480 sonar-scanner "$@" -Dsonar.typescript.tsconfigPaths=/tmp/asoc-tsconfig.json -Dsonar.scanner.skipJreProvisioning=true -Dsonar.projectKey="$PROJECT_KEY" -Dsonar.sources=/input \
  -Dsonar.projectBaseDir=/input -Dsonar.working.directory=/tmp/asoc-work \
  -Dsonar.scm.revision="$COMMIT_SHA" -Dsonar.scm.disabled=true >/tmp/scanner.log 2>&1 || { touch /tmp/asoc-failed; sleep 15; exit 1; }
cp /tmp/asoc-work/report-task.txt /tmp/asoc-done
sleep 35
"""

DOTNET_SCRIPT = '''
set -eu
for n in $(seq 1 60); do test ! -e /tmp/asoc-start || break; sleep 1; done
test -e /tmp/asoc-start
export DOTNET_ROOT=/opt/dotnet PATH=/opt/dotnet:$PATH HOME=/tmp/dotnet-home DOTNET_CLI_HOME=/tmp/dotnet-home XDG_RUNTIME_DIR=/tmp/dotnet-runtime DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1
# Patched .NET runtimes require a private writable directory for named mutexes.
mkdir -p "$HOME" "$XDG_RUNTIME_DIR"
chmod 700 "$HOME" "$XDG_RUNTIME_DIR"
scanner=/opt/sonar-dotnet/tools/netcoreapp3.1/any/SonarScanner.MSBuild.dll
dotnet "$scanner" begin /k:"$PROJECT_KEY" /d:sonar.host.url="$SONAR_HOST_URL" /d:sonar.token="$SONAR_TOKEN" /d:sonar.scm.revision="$COMMIT_SHA" /d:sonar.scanner.skipJreProvisioning=true >/tmp/scanner.log 2>&1 &&
env -u SONAR_TOKEN sh /tmp/asoc-build.sh >>/tmp/scanner.log 2>&1 &&
dotnet "$scanner" end /d:sonar.token="$SONAR_TOKEN" >>/tmp/scanner.log 2>&1 || { touch /tmp/asoc-failed; sleep 15; exit 1; }
cp /input/.sonarqube/out/.sonar/report-task.txt /tmp/asoc-done
sleep 35
'''


def private(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        info = os.fstat(file.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or info.st_size > 16384
        ):
            raise ValueError("Private worker config required")
        return json.loads(file.read(16385))


def api_config(config):
    url = urlsplit(config["api"])
    if (
        (
            url.scheme != "https"
            and not (url.scheme == "http" and url.hostname in {"localhost", "127.0.0.1", "::1"})
        )
        or url.path not in {"", "/"}
        or not url.hostname
        or url.username is not None
        or url.password is not None
        or url.query
        or url.fragment
    ):
        raise ValueError("Use approved HTTPS API or loopback")
    if (
        not re.fullmatch(r"asoc_runner_[A-Za-z0-9_-]{43}", config["runner_token"])
        or not re.fullmatch(r"[a-f0-9]{64}", config["server_container_id"])
        or not re.fullmatch(r"[a-f0-9]{64}", config["network_id"])
        or not IMAGE.fullmatch(config["image"])
        or not re.fullmatch(r"[!-~]{8,4096}", config["analysis_token"])
    ):
        raise ValueError("Invalid worker binding")
    uuid.UUID(config["project_id"])


def call(session, config, method, path, lease=None, body=None, stream=False):
    headers = {"Authorization": "Bearer " + config["runner_token"]}
    if lease:
        headers["X-Sonar-Lease"] = lease
    resp = session.request(
        method,
        config["api"].rstrip("/") + "/api/v1/internal/sonar/" + path,
        headers=headers,
        json=body,
        allow_redirects=False,
        timeout=(3, 20),
        stream=stream,
        verify=config.get("ca_file", True),
    )
    if resp.status_code not in {200, 204}:
        resp.close()
        raise RuntimeError("Sonar worker API refused request")
    return resp


def docker(*args, extra_env=None, timeout=30):
    return subprocess.run(
        ["docker", *args],
        check=True,
        capture_output=True,
        timeout=timeout,
        env={**os.environ, **(extra_env or {})},
    ).stdout


def peer(config, container_id=None):
    network = json.loads(docker("network", "inspect", config["network_id"]))[0]
    connections = network.get("Containers") or {}
    expected = {config["server_container_id"]}
    if config.get("database_container_id"):
        if not re.fullmatch(r"[a-f0-9]{64}", config["database_container_id"]):
            raise ValueError("Invalid database peer")
        expected.add(config["database_container_id"])
    if container_id:
        expected.add(container_id)
    if (
        network.get("Id") != config["network_id"]
        or network["Internal"] is not True
        or set(connections) != expected
    ):
        raise ValueError("Dedicated Docker internal network and exact peers required")
    server = json.loads(docker("inspect", config["server_container_id"]))[0]
    if (
        server["Id"] != config["server_container_id"]
        or not server["State"]["Running"]
        or set(server["NetworkSettings"]["Networks"]) != {network["Name"]}
        or any(server["NetworkSettings"]["Ports"].values())
    ):
        raise ValueError("Unexpected server identity, network or published ports")
    if container_id:
        child = json.loads(docker("inspect", container_id))[0]
        if set(child["NetworkSettings"]["Networks"]) != {network["Name"]}:
            raise ValueError("Unexpected scanner network")
    address = ipaddress.IPv4Interface(connections[config["server_container_id"]]["IPv4Address"]).ip
    return "http://" + str(address) + ":9000"


def extract(source, destination, *, full=False):
    manifest = inspect_zip(source)
    selected = [r for r in manifest if full or supported(r["path"])]
    if any(r["path"].endswith(".java") for r in selected):
        selected.extend(r for r in manifest if java_binary_root(r["path"]))
    if not selected or sum(x["bytes"] for x in selected) > 128 * 1024**2:
        raise ValueError("Unsupported input")
    with zipfile.ZipFile(source) as archive:
        names = {unicodedata.normalize("NFC", i.filename): i for i in archive.infolist()}
        for row in selected:
            path = destination / row["path"]
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            with archive.open(names[row["path"]]) as src, path.open("xb") as dst:
                shutil.copyfileobj(src, dst, 64 * 1024)
            path.chmod(0o444)


def scanner(config, job, directory, state):
    from services.codeql.build_options import validate
    build = job.get("build", {})
    validate({"sonar": build})
    if job["image"] not in {config["image"], config.get("dotnet_image"), *config.get("build_images", [])}:
        raise ValueError("Unapproved build image on worker")
    dotnet = job.get("profile") == "dotnet-build-v1"
    for k in ("project_id", "server_ref", "report_origin"):
        if config[k] != job[k]:
            raise ValueError("Worker binding mismatch")
    if job.get("profile") not in (PROFILE, "python-static-v1", "dotnet-build-v1") or not re.fullmatch(
        r"[a-f0-9]{40}", job["commit_sha"]
    ):
        raise ValueError("Unexpected job scope")
    token = (
        config["analysis_token"]
        if config["project_key"] == job["project_key"]
        else (config.get("ci_project_tokens", {}).get(job["project_key"]))
    )
    if not token:
        raise ValueError("No analysis token bound to Sonar project")
    origin = peer(config)
    binary_roots = {
        root
        for file in directory.rglob("*.class")
        if (root := java_binary_root(file.relative_to(directory)))
    }
    # Sonar accepts this property as comma-separated paths (not a shell expression).
    if any("," in root or not re.fullmatch(r"[\w/ .-]+", root) for root in binary_roots):
        raise ValueError("Unsupported Java class directory")
    report = external_report(directory, job, config["image"])
    env = {
        "SONAR_HOST_URL": origin,
        "PROJECT_KEY": job["project_key"],
        "JAVA_BINARIES": ",".join("/input/" + root for root in sorted(binary_roots)),
        "COMMIT_SHA": job["commit_sha"],
        "SONAR_TOKEN": token,
        "SONAR_USER_HOME": "/tmp/sonar",
    }
    if not dotnet:
        env["DEVARD_REPORT_SHA256"] = hashlib.sha256(report).hexdigest() if report else ""
    # No mounts, host port, engine socket or project-defined scanner configuration.
    identity = (
        docker(
            "create",
            "--rm",
            "--label",
            "appsec.sonar=" + job["id"],
            "--name",
            "appsec-sonar-" + secrets.token_hex(8),
            "--network",
            config["network_id"],
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--user",
            "1000:1000",
            "--cpus",
            "1",
            "--memory",
            "4g",
            "--pids-limit",
            "512",
            "--log-driver",
            "none",
            "--workdir",
            "/input",
            "--tmpfs",
            "/input:rw,nosuid,nodev,noexec,size=160m,mode=0777",
            "--tmpfs",
            "/tmp:rw,nosuid,nodev,size=1200m,mode=1777",
            *[arg for k in env for arg in ("-e", k)],
            "--entrypoint",
            "/bin/sh",
            job["image"],
            "-c",
            DOTNET_SCRIPT if dotnet else SCRIPT,
            extra_env=env,
        )
        .decode()
        .strip()
    )
    try:
        state()
        docker("start", identity)
        peer(config, identity)
        with tempfile.TemporaryFile() as staged:
            with tarfile.open(fileobj=staged, mode="w") as archive:
                for file in directory.rglob("*"):
                    if file.is_file() and (
                        dotnet or bool(build) or supported(str(file.relative_to(directory)))
                        or java_binary_root(file.relative_to(directory))
                    ):
                        if job["profile"] == "python-static-v1" and file.suffix != ".py":
                            continue
                        archive.add(file, arcname=file.relative_to(directory), recursive=False)
            staged.seek(0)
            subprocess.run(
                ["docker", "exec", "-i", identity, "tar", "-xf", "-", "-C", "/input"],
                stdin=staged,
                capture_output=True,
                check=True,
                timeout=90,
            )
        if report:
            # Keep the generated report on private tmpfs, outside the source tree.
            subprocess.run(
                [
                    "docker", "exec", "-i", identity, "sh", "-c",
                    "set -Ce; umask 077; cat > /tmp/devard-issues.json; "
                    "chmod 400 /tmp/devard-issues.json",
                ],
                input=report,
                check=True,
                capture_output=True,
                timeout=30,
            )
        command = build.get("commands", {}).get("build")
        if dotnet and not command:
            projects = sorted([p for p in directory.rglob('*') if p.suffix in {'.sln','.slnx','.csproj','.vbproj'}], key=lambda p: (len(p.relative_to(directory).parts), p.suffix not in {'.sln','.slnx'}, str(p)))
            if not projects:
                raise ValueError("No .NET solution or project")
            command = {"cwd": ".", "argv": ["dotnet", "build", str(projects[0].relative_to(directory)), "--no-incremental", "--disable-build-servers", "--ignore-failed-sources", "-p:UseSharedCompilation=false", "-p:NuGetAudit=false"]}
        if command:
            script = 'set -eu\ncd ' + shlex.quote('/input/' + command['cwd']) + '\nexec ' + shlex.join(command['argv']) + '\n'
            subprocess.run(["docker","exec","-i",identity,"sh","-c","cat > /tmp/asoc-build.sh"],input=script.encode(),check=True,capture_output=True,timeout=30)
        state()
        peer(config, identity)
        docker("exec", identity, "touch", "/tmp/asoc-start")
        deadline = datetime.fromisoformat(job["deadline"]).timestamp()
        while time.time() < deadline:
            state()
            peer(config, identity)
            if docker("inspect", "--format", "{{.State.Running}}", identity).strip() != b"true":
                raise RuntimeError("Scanner exited without submission")
            flags = docker(
                "exec",
                identity,
                "sh",
                "-c",
                "if test -f /tmp/asoc-done; then echo ready; elif test -f /tmp/asoc-failed; then echo failed; fi",
            ).strip()
            if flags == b"failed":
                raise RuntimeError("Scanner returned failure")
            if flags == b"ready":
                raw = docker("exec", identity, "head", "-c", "16385", "/tmp/asoc-done")
                if len(raw) > 16384:
                    raise ValueError("Oversized task receipt")
                fields = dict(row.split("=", 1) for row in raw.decode().splitlines() if "=" in row)
                if (
                    fields.get("projectKey") != job["project_key"]
                    or fields.get("serverUrl") != origin
                    or not REF.fullmatch(fields.get("ceTaskId", ""))
                ):
                    raise ValueError("Invalid task receipt")
                return fields["ceTaskId"]
            time.sleep(2)
        raise RuntimeError("Scanner deadline")
    finally:
        cleanup = subprocess.run(["docker", "rm", "-f", identity], capture_output=True, timeout=30)
        if cleanup.returncode and b"No such container" not in cleanup.stderr:
            raise RuntimeError("Could not clean up scanner container")


def process(config):
    api_config(config)
    with requests.Session() as session:
        session.trust_env = False
        with call(session, config, "POST", "lease", body={}) as response:
            if response.status_code == 204:
                return False
            job = response.json()
        prefix = str(uuid.UUID(job["id"])) + "/"
        lease = job["lease"]

        def state():
            with call(session, config, "GET", prefix + "state", lease) as response:
                if response.json()["status"] != "running":
                    raise RuntimeError("Cancelled")

        result = {"status": "interrupted", "ce_task_id": None}
        try:
            if job["project_id"] != config["project_id"]:
                raise ValueError("Wrong project")
            with tempfile.TemporaryDirectory(prefix="asoc-sonar-") as tmp:
                folder = Path(tmp)
                source = folder / "snapshot.zip"
                files = folder / "input"
                files.mkdir()
                sha = hashlib.sha256()
                with (
                    source.open("xb") as output,
                    call(session, config, "GET", prefix + "input", lease, stream=True) as response,
                ):
                    for chunk in response.iter_content(65536):
                        if output.tell() + len(chunk) > 250 * 1024**2:
                            raise ValueError("Archive limit")
                        output.write(chunk)
                        sha.update(chunk)
                if sha.hexdigest() != job["archive_sha256"]:
                    raise ValueError("Source digest mismatch")
                extract(source, files, full=bool(job.get("build")) or job.get("profile") == "dotnet-build-v1")
                task = scanner(config, job, files, state)
                result = {"status": "submitted", "ce_task_id": task}
        finally:
            with call(session, config, "POST", prefix + "complete", lease, body=result):
                pass
        return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()

    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, stop)
    while True:
        try:
            process(private(args.config))
        except (
            ValueError,
            KeyError,
            RuntimeError,
            OSError,
            requests.RequestException,
            subprocess.SubprocessError,
        ):
            if stopping:
                return
            print("Sonar worker interrupted; review binding and submission state", flush=True)
            if args.once:
                raise SystemExit(1) from None
        if args.once:
            return
        time.sleep(3)


if __name__ == "__main__":
    main()
