import json
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from services.containers import process, watchdog

IMAGE = "scanner@sha256:" + "a" * 64


@pytest.fixture
def docker(monkeypatch, tmp_path):
    monkeypatch.setenv("ASOC_CONTAINER_ENGINE", "docker")
    heartbeat = tmp_path / "heartbeat"
    heartbeat.touch()
    monkeypatch.setenv("DEVARD_WATCHDOG_HEARTBEAT", str(heartbeat))
    return heartbeat


def test_native_is_unchanged(monkeypatch):
    monkeypatch.delenv("ASOC_CONTAINER_ENGINE", raising=False)
    args = ["podman", "run", "--timeout=10", IMAGE, "--timeout=30"]
    assert process.argv(args) == args


def test_deadline_preserves_scanner_arguments_and_isolation(docker):
    args = process.argv(
        [
            "podman",
            "run",
            "--timeout",
            "10",
            "--network=none",
            "--read-only",
            "--read-only-tmpfs=false",
            "--http-proxy=false",
            "--cap-drop=ALL",
            "--memory=1g",
            "--pids-limit=32",
            "--volume",
            "/jobs:/input:ro,Z",
            IMAGE,
            "--timeout=30",
        ]
    )
    assert args[0] == "docker"
    assert "--timeout=30" in args
    assert "--network=none" in args and "--read-only" in args
    assert "--cap-drop=ALL" in args and "--memory=1g" in args and "--pids-limit=32" in args
    assert "/jobs:/input:ro,z" in args
    deadline = next(x for x in args if x.startswith("devard.expires="))
    assert time.time() < float(deadline.split("=")[1]) <= time.time() + 10
    assert "--privileged" not in args


def test_missing_watchdog_refuses_scanner(docker):
    os.utime(docker, (0, 0))
    with pytest.raises(RuntimeError, match="watchdog"):
        process.argv(["podman", "run", "--timeout=60", IMAGE])


def test_exists_probe_is_quiet_and_preserves_failure(docker, monkeypatch):
    def run(args, **kwargs):
        assert args[:3] == ["docker", "image", "inspect"]
        assert kwargs["stdout"] == process.DEVNULL
        assert kwargs["stderr"] == process.DEVNULL
        return SimpleNamespace(returncode=1)

    monkeypatch.setattr(process._subprocess, "run", run)
    assert process.run(["podman", "image", "exists", IMAGE]).returncode == 1


def test_docker_container_listing_normalized(docker, monkeypatch):
    row = {"ID": "abc", "Labels": "appsec.owner=worker,appsec.deadline=2030-01-01T00:00:00Z"}
    monkeypatch.setattr(
        process._subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(stdout=json.dumps(row).encode(), returncode=0),
    )
    value = process.run(["podman", "ps", "--format=json"], stdout=process.PIPE)
    normalized = json.loads(value.stdout)[0]
    assert normalized["Id"] == "abc"
    assert normalized["Labels"]["appsec.owner"] == "worker"


def test_watchdog_removes_only_expired_selected_containers(monkeypatch):
    calls = []

    def output(args, **kwargs):
        assert args == [
            "docker",
            "ps",
            "-aq",
            "--filter",
            "label=devard.expires",
            "--filter",
            "label=devard.executor=legacy",
        ]
        return b"expired\nlive\n"

    def run(args, **kwargs):
        calls.append(args)
        deadline = 9 if args[-1] == "expired" else 11
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps([{"Config": {"Labels": {"devard.expires": str(deadline)}}}]).encode(),
        )

    monkeypatch.setattr(watchdog.subprocess, "check_output", output)
    monkeypatch.setattr(watchdog.subprocess, "run", run)
    watchdog.sweep(now=10)
    assert ["docker", "rm", "-f", "expired"] in calls
    assert ["docker", "rm", "-f", "live"] not in calls


def test_executor_manifest_keeps_socket_out_of_application(tmp_path, monkeypatch):
    from infra.production import containers

    (tmp_path / "runtime").mkdir()
    (tmp_path / "runtime/runtime.json").write_text(
        json.dumps({"APPSEC_FRONTEND_URL": "https://devard.example.com"})
    )
    (tmp_path / "starter-host-address").write_text("172.17.0.1")
    monkeypatch.setattr(
        containers,
        "manifest",
        lambda *a: {
            "services": {"api": {"volumes": ["/runtime:/runtime:ro"]}, "web": {}},
            "networks": {"outbound": {}},
        },
    )
    original = Path.stat
    monkeypatch.setattr(
        Path,
        "stat",
        lambda path, *a, **kw: (
            SimpleNamespace(st_gid=998)
            if str(path) == "/var/run/docker.sock"
            else original(path, *a, **kw)
        ),
    )
    (tmp_path / "docker-volumes.json").write_text(
        json.dumps({"state": "devard-state", "source": "devard-source-abc"})
    )
    doc = containers.executor_manifest(tmp_path)
    assert doc["volumes"]["deployment-state"] == {"external": True, "name": "devard-state"}
    assert (
        "deployment-source:/devard-source-anchor:ro"
        in doc["services"]["executor-watchdog"]["volumes"]
    )
    for name in ("api", "web", "static-runner", "dast-runner", "sonar-runner"):
        assert "anchor" not in json.dumps(doc["services"][name])
    for name in ("api", "web"):
        assert "docker.sock" not in json.dumps(doc["services"][name])
    for name in ("static-runner", "dast-runner", "sonar-runner"):
        service = doc["services"][name]
        assert service["user"] == "1000:1000"
        assert service["cap_drop"] == ["ALL"]
        assert service["read_only"] is True
        assert not service.get("privileged")
        assert service["depends_on"]["executor-watchdog"]["condition"] == "service_healthy"


@pytest.mark.parametrize("image", [IMAGE, "local-build:tag", "sha256:" + "b" * 64])
def test_application_argv_is_never_translated(docker, image):
    suffix = [image, "--timeout", "10", "--http-proxy=false", "--read-only-tmpfs=false"]
    result = process.argv(["podman", "run", "--name", "job", "--timeout=15", *suffix])
    assert result[-len(suffix) :] == suffix


@pytest.mark.parametrize("kind", ["container", "image", "network", "volume"])
def test_existence_probe_never_dumps_environment(docker, kind):
    args = process.argv(["podman", kind, "exists", "name"])
    assert any(value.startswith("--format={{.") for value in args)
    assert "Env" not in " ".join(args)


def test_copied_identity_passes_owner_only_validation(tmp_path, monkeypatch):
    from infra.ops.common import private_json
    from infra.production import containers

    source, dest = tmp_path / "source.json", tmp_path / "identity.json"
    source.write_text(json.dumps({"APPSEC_RUNNER_IDENTITIES_JSON": "[]"}))
    dest.write_text("{}")
    dest.chmod(0o644)  # Repair an interrupted install with previously public mode.
    owners = []
    monkeypatch.setattr(containers.os, "chown", lambda path, uid, gid: owners.append((uid, gid)))
    containers.copy_identity(source, dest)
    assert private_json(dest) == {"APPSEC_RUNNER_IDENTITIES_JSON": "[]"}
    assert dest.stat().st_mode & 0o777 == 0o600
    assert owners == [(1000, 1000)]


def test_installer_rejects_other_state_without_mutation(tmp_path, monkeypatch):
    from infra.production import containers

    def output(args):
        if args[1] == "ps":
            return b"container-id\n"
        return json.dumps(
            [
                {
                    "Config": {
                        "Labels": {
                            "com.docker.compose.project.config_files": "/another/state/compose.json"
                        }
                    }
                }
            ]
        ).encode()

    monkeypatch.setattr(containers.subprocess, "check_output", output)
    with pytest.raises(ValueError, match="another state"):
        containers.check_engine_ownership(tmp_path)
    assert not list(tmp_path.iterdir())


def test_installer_rejects_orphaned_volumes(tmp_path, monkeypatch):
    from infra.production import containers

    monkeypatch.setattr(
        containers.subprocess,
        "check_output",
        lambda args: b"" if args[1] == "ps" else b"devard_postgres\n",
    )
    with pytest.raises(ValueError, match="volumes"):
        containers.check_engine_ownership(tmp_path)


def test_watchdog_selects_only_its_installation(monkeypatch):
    monkeypatch.setenv("DEVARD_EXECUTOR_SCOPE", "installation-a")
    calls = []

    def output(args, **kwargs):
        calls.append(args)
        return b""

    monkeypatch.setattr(watchdog.subprocess, "check_output", output)
    watchdog.sweep()
    assert calls == [
        [
            "docker",
            "ps",
            "-aq",
            "--filter",
            "label=devard.expires",
            "--filter",
            "label=devard.executor=installation-a",
        ]
    ]
