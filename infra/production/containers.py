"""Full Compose installation with sibling Docker scanner containers, without a VM."""

import argparse
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

from infra.production.compose import ROOT, manifest

IMAGE = "devard-executor:local"


def scope(state):
    return hashlib.sha256(str(Path(state).resolve()).encode()).hexdigest()[:24]


def copy_identity(source, destination):
    from infra.ops.common import write_private

    write_private(destination, json.loads(Path(source).read_text()))
    os.chown(destination, 1000, 1000)


def check_engine_ownership(state):
    """Never let Compose reuse another installation's containers or volumes."""
    allowed = {str(state / name) for name in ("compose.json", "watchdog-compose.json")}
    ids = (
        subprocess.check_output(
            ["docker", "ps", "-aq", "--filter", "label=com.docker.compose.project=devard"]
        )
        .decode()
        .split()
    )
    for identity in ids:
        record = json.loads(subprocess.check_output(["docker", "inspect", identity]))[0]
        files = (
            record.get("Config", {})
            .get("Labels", {})
            .get("com.docker.compose.project.config_files", "")
            .split(",")
        )
        if not files or not set(files) <= allowed:
            raise ValueError("Docker Engine already hosts Devard with another state directory")
    if not (state / "docker-executors").exists():
        volumes = (
            subprocess.check_output(
                [
                    "docker",
                    "volume",
                    "ls",
                    "-q",
                    "--filter",
                    "label=com.docker.compose.project=devard",
                ]
            )
            .decode()
            .split()
        )
        if volumes:
            raise ValueError(
                "Existing Devard volumes require the original state directory or explicit recovery"
            )
        for kind, name in [("container", "devard-sonar"), ("container", "devard-sonar-db")]:
            if (
                subprocess.run(["docker", kind, "inspect", name], capture_output=True).returncode
                == 0
            ):
                raise ValueError("Existing managed Sonar resources require an explicit migration")


def ownership(path, uid=1000):
    for item in [path, *path.rglob("*")]:
        if not item.is_symlink():
            os.chown(item, uid, uid)


def executor_manifest(state, release=None):
    state = Path(state)
    home = state / "executor"
    socket = os.environ.get("DEVARD_HOST_SOCKET", "/var/run/docker.sock")
    gid = Path("/var/run/docker.sock").stat().st_gid
    if release is None:
        release = (
            json.loads((ROOT / "RELEASE.json").read_text())["id"]
            if (ROOT / "RELEASE.json").exists()
            else "candidate"
        )
    doc = manifest(state, release)
    base = {
        "image": IMAGE,
        "restart": "unless-stopped",
        "init": True,
        "user": "1000:1000",
        "group_add": [str(gid)],
        "read_only": True,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "pids_limit": 256,
        "mem_limit": "1g",
        "cpus": 1,
        "tmpfs": ["/tmp:rw,nosuid,size=256m"],
        "working_dir": str(ROOT),
        "entrypoint": ["python", "-m"],
        "volumes": [f"{ROOT}:{ROOT}:ro", f"{home}:{home}", f"{socket}:/var/run/docker.sock"],
        "environment": {
            "ASOC_CONTAINER_ENGINE": "docker",
            "DEVARD_EXECUTOR_SCOPE": scope(state),
            "HOME": str(home),
            "TMPDIR": str(home / "tmp"),
            "DEVARD_WATCHDOG_HEARTBEAT": str(home / "watchdog/heartbeat"),
            "DOCKER_CONFIG": "/tmp/docker-config",
        },
        "networks": ["outbound"],
        "logging": {"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}},
    }
    url = json.loads((state / "runtime/runtime.json").read_text())["APPSEC_FRONTEND_URL"]
    if (home / "api-ca-bundle.pem").is_file():
        base["environment"].update(
            {
                "SSL_CERT_FILE": str(home / "api-ca-bundle.pem"),
                "REQUESTS_CA_BUNDLE": str(home / "api-ca-bundle.pem"),
            }
        )
    watchdog = {
        **base,
        "command": ["services.containers.watchdog"],
        "healthcheck": {
            "test": [
                "CMD",
                "python",
                "-c",
                "from services.containers.process import watchdog_ready; watchdog_ready()",
            ],
            "interval": "5s",
            "timeout": "3s",
            "retries": 3,
        },
    }
    watchdog["volumes"] = [
        f"{ROOT}:{ROOT}:ro",
        f"{home / 'watchdog'}:{home / 'watchdog'}",
        f"{socket}:/var/run/docker.sock",
    ]
    watchdog["environment"] = {**base["environment"], "TMPDIR": "/tmp"}
    volume_file = state / "docker-volumes.json"
    if volume_file.is_file():
        # The trusted watchdog already has Docker-administrator authority. Keep
        # volume references here so ordinary volume pruning cannot erase state
        # used through sibling-container bind mounts. Application services do
        # not receive the deployment root or Docker socket.
        for kind, volume in json.loads(volume_file.read_text()).items():
            if kind not in {"state", "source"} or not re.fullmatch(r"[a-zA-Z0-9_.-]+", volume):
                raise ValueError("Invalid portable volume metadata")
            key = "deployment-" + kind
            doc.setdefault("volumes", {})[key] = {"external": True, "name": volume}
            watchdog["volumes"].append(f"{key}:/devard-{kind}-anchor:ro")
    doc["services"]["executor-watchdog"] = watchdog
    dependencies = {"executor-watchdog": {"condition": "service_healthy"}}
    doc["services"]["static-runner"] = {
        **base,
        "depends_on": dependencies,
        "command": [
            "infra.production.runner_entry",
            str(home / "identities.json"),
            "--api",
            url,
            "--profile",
            str(home / "profile.json"),
            "--workspace",
            str(home / "jobs"),
            "--runner-id",
            "starter-static-01",
        ],
    }
    doc["services"]["dast-runner"] = {
        **base,
        "depends_on": dependencies,
        "command": ["services.dast", "--api", url, "--identity", str(home / "dast-identity.json")],
    }
    doc["services"]["sonar-runner"] = {
        **base,
        "depends_on": dependencies,
        "command": ["services.sonar", "--config", str(home / "sonar/worker.json")],
    }
    bridge = (state / "starter-host-address").read_text().strip()
    doc["services"]["sonar-gateway"] = {
        **base,
        "command": ["infra.production.starter_sonar", "serve", str(home / "sonar")],
        "ports": [f"{bridge}:19090:19090"],
    }
    return doc


def stop_executors(compose, state):
    # Stop job producers first; keep the watchdog alive until jobs are removed.
    document = json.loads(Path(compose[compose.index("-f") + 1]).read_text())
    workers = [
        name
        for name in ("static-runner", "dast-runner", "sonar-runner")
        if name in document["services"]
    ]
    if workers:
        subprocess.run([*compose, "stop", *workers], check=True)
    ids = (
        subprocess.check_output(
            [
                "docker",
                "ps",
                "-aq",
                "--filter",
                "label=devard.expires",
                "--filter",
                "label=devard.executor=" + scope(state),
            ]
        )
        .decode()
        .split()
    )
    if ids:
        subprocess.run(["docker", "rm", "-f", *ids], check=True)
    subprocess.run([*compose, "stop"], check=True)
    for name in ("devard-sonar", "devard-sonar-db"):
        if (
            subprocess.run(["docker", "container", "inspect", name], capture_output=True).returncode
            == 0
        ):
            subprocess.run(["docker", "stop", name], check=True)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action", choices=["up", "status", "logs", "stop", "credentials", "ca", "check", "refresh-databases"]
    )
    parser.add_argument("--state", type=Path, default=Path("/var/lib/devard"))
    address = parser.add_mutually_exclusive_group()
    address.add_argument("--domain")
    address.add_argument(
        "--local", action="store_true", help="Loopback-only HTTPS without public DNS"
    )
    parser.add_argument("--admin-username")
    parser.add_argument("--config", type=Path, default=Path("config.json"))
    args = parser.parse_args()
    state = args.state
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock = (state / "docker-install.lock").open("w")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    marker = state / "docker-executors"
    compose = ["docker", "compose", "-p", "devard", "-f", str(state / "compose.json")]
    if args.action != "up":
        if not marker.exists():
            parser.error("No Docker executor installation exists in this state directory")
        if args.action == "refresh-databases":
            from infra.production.refresh_databases import refresh

            if not (state / "compose.json").is_file():
                parser.error("A running full Docker installation is required")
            try:
                refresh(state, compose)
            except Exception as exc:
                # Exceptions from private profiles, requests and Compose may include credentials.
                raise SystemExit(
                    f"Database refresh failed ({type(exc).__name__}). Check vendor freshness, "
                    "proxy access, installed release, and matching profiles."
                ) from None
            return
        if not (state / "compose.json").exists():
            compose[-1] = str(state / "watchdog-compose.json")
        if args.action == "ca":
            runtime = json.loads((state / "runtime/runtime.json").read_text())
            if runtime.get("DEVARD_LOCAL_INSTALLATION") != "1":
                parser.error("CA export is only available for the local installation")
            print((state / "ca/ca.crt").read_text(), end="")
        elif args.action == "credentials":
            print((state / "initial-access.txt").read_text())
        elif args.action == "check":
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "infra.production.cli",
                    "starter-check",
                    "--state",
                    str(state),
                ],
                check=True,
            )
        else:
            operation = {
                "status": ["ps", "--all"],
                "logs": ["logs", "--tail", "100"],
                "stop": ["stop"],
            }[args.action]
            if args.action == "stop":
                stop_executors(compose, state)
            else:
                subprocess.run([*compose, *operation], check=True)
        return
    if (state / "runtime/runtime.json").exists() and not marker.exists():
        parser.error("Existing deployment: use a fresh DEVARD_STATE or an explicit migration")
    if os.environ.get("DEVARD_STATE_VOLUME"):
        volumes = {
            kind: os.environ.get("DEVARD_" + kind.upper() + "_VOLUME", "")
            for kind in ("state", "source")
        }
        if any(not re.fullmatch(r"[a-zA-Z0-9_.-]+", value) for value in volumes.values()):
            parser.error("Invalid portable volume names")
        (state / "docker-volumes.json").write_text(json.dumps(volumes))
    try:
        check_engine_ownership(state)
    except ValueError as exc:
        parser.error(str(exc))
    info = json.loads(subprocess.check_output(["docker", "info", "--format", "{{json .}}"]))
    from infra.production.host_checks import check

    try:
        for warning in check(info):
            print(warning, file=sys.stderr)
    except ValueError as exc:
        parser.error(str(exc))
    from infra.production.cli import ensure_deployment_state

    if (
        not args.domain
        and not args.config.exists()
        and not (state / "runtime/runtime.json").exists()
    ):
        args.local = True
    args.action = "deploy"
    ensure_deployment_state(args)
    marker.touch(mode=0o600)
    home = state / "executor"
    home.mkdir(exist_ok=True)
    runtime = json.loads((state / "runtime/runtime.json").read_text())
    if runtime.get("DEVARD_LOCAL_INSTALLATION") == "1":
        import certifi

        # Trust the local installation CA alongside public roots; never disable TLS verification.
        bundle = home / "api-ca-bundle.pem"
        bundle.write_text(
            Path(certifi.where()).read_text() + "\n" + (state / "ca/ca.crt").read_text()
        )
        bundle.chmod(0o444)
    for child in ("tmp", "watchdog", "jobs"):
        (home / child).mkdir(exist_ok=True)
    from infra.production.install_network import download_args, prepare_images

    # Do all image transfers before stopping existing executors.
    bridge = (
        subprocess.check_output(
            [
                "docker",
                "network",
                "inspect",
                "bridge",
                "--format",
                "{{(index .IPAM.Config 0).Gateway}}",
            ]
        )
        .decode()
        .strip()
    )
    (state / "starter-host-address").write_text(bridge)
    doc = executor_manifest(state)
    prepare_images(doc)
    ownership(home)
    if (state / "compose.json").exists():
        existing = json.loads((state / "compose.json").read_text())["services"]
        workers = [
            name
            for name in ("static-runner", "dast-runner", "sonar-runner", "sonar-gateway")
            if name in existing
        ]
        if workers:
            subprocess.run([*compose, "stop", *workers], check=True)
    # Only watchdog is needed before scanner preparation. No worker sees missing credentials.
    watchdog_doc = {
        "services": {"executor-watchdog": doc["services"]["executor-watchdog"]},
        "networks": {"outbound": {}},
        "volumes": {
            key: value
            for key, value in doc.get("volumes", {}).items()
            if key.startswith("deployment-")
        },
    }
    watchdog_file = state / "watchdog-compose.json"
    watchdog_file.write_text(json.dumps(watchdog_doc))
    subprocess.run(
        [
            "docker",
            "compose",
            "-p",
            "devard",
            "-f",
            str(watchdog_file),
            "up",
            "-d",
            "--wait",
            "--wait-timeout",
            "45",
        ],
        check=True,
    )
    env = {
        **os.environ,
        "DEVARD_EXECUTOR_SCOPE": scope(state),
        "HOME": str(home),
        "TMPDIR": str(home / "tmp"),
        "DEVARD_WATCHDOG_HEARTBEAT": str(home / "watchdog/heartbeat"),
    }
    # Preparation has only the executor directory, never the control-plane credentials.
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--init",
            "-v",
            os.environ.get("DEVARD_HOST_SOCKET", "/var/run/docker.sock") + ":/var/run/docker.sock",
            "-v",
            f"{ROOT}:{ROOT}:ro",
            "-v",
            f"{home}:{home}",
            "-w",
            str(ROOT),
            *[
                arg
                for key in ("HOME", "TMPDIR", "DEVARD_WATCHDOG_HEARTBEAT", "DEVARD_EXECUTOR_SCOPE")
                for arg in ("-e", f"{key}={env[key]}")
            ],
            *download_args(),
            "--entrypoint",
            "python",
            IMAGE,
            "-m",
            "infra.production.starter_profiles",
            str(home / "profile.json"),
        ],
        check=True,
    )
    prepared = state / "starter-prepared"
    prepared.mkdir(exist_ok=True)
    shutil.copyfile(home / "profile.json", prepared / "profile.json")
    starter = state / "starter"
    starter.mkdir(exist_ok=True)
    os.chown(starter, 10001, 10001)
    shutil.copyfile(home / "dast-profiles.json", starter / "dast-profiles.json")
    os.chown(starter / "dast-profiles.json", 10001, 10001)
    subprocess.run(
        [
            sys.executable,
            "-m",
            "infra.production.cli",
            "deploy",
            "--state",
            str(state),
            "--prebuilt",
            "--starter-profile",
            str(prepared / "profile.json"),
        ],
        check=True,
    )
    for name in ("identities.json", "dast-identity.json", "sonar-identity.json"):
        copy_identity(starter / name, home / name)
    os.environ.update(
        {
            key: env[key]
            for key in ("HOME", "TMPDIR", "DEVARD_WATCHDOG_HEARTBEAT", "DEVARD_EXECUTOR_SCOPE")
        }
    )
    from infra.production.starter_sonar import prepare

    url = json.loads((state / "runtime/runtime.json").read_text())["APPSEC_FRONTEND_URL"]
    prepare(home / "sonar", home / "sonar-identity.json", url, "0.0.0.0")
    if (home / "api-ca-bundle.pem").is_file():
        worker_path = home / "sonar/worker.json"
        worker = json.loads(worker_path.read_text())
        worker["ca_file"] = str(home / "api-ca-bundle.pem")
        worker_path.write_text(json.dumps(worker))
    for source, destination in [("binding.json", "sonar.json"), ("ca.pem", "sonar-ca.pem")]:
        target = state / "integrations" / destination
        shutil.copyfile(home / "sonar" / source, target)
        os.chown(target, 10001, 10001)
    ownership(home)
    path = state / "compose.json"
    path.write_text(json.dumps(executor_manifest(state), indent=2))
    path.chmod(0o600)
    subprocess.run([*compose, "config", "--quiet"], check=True)
    subprocess.run([*compose, "up", "-d", "--wait", "--wait-timeout", "300"], check=True)
    (starter / "started-at").write_text(str(int(time.time())))
    os.chown(starter / "started-at", 10001, 10001)
    for attempt in range(20):
        result = subprocess.run(
            [
                *compose,
                "run",
                "--rm",
                "--no-deps",
                "-v",
                f"{starter}:/starter:ro",
                "api",
                "manage",
                "bootstrap_starter",
                "--check",
            ],
            stdout=subprocess.DEVNULL,
        )
        if result.returncode == 0:
            print(f"Devard ready at {url}. Credentials: {state}/initial-access.txt")
            return
        time.sleep(3)
    raise SystemExit(
        "Executor heartbeats missing; inspect ./devard docker logs. Setup is not verified."
    )


if __name__ == "__main__":
    main()
