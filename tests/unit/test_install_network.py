import json
import os
import subprocess
import urllib.error
from pathlib import Path
from types import SimpleNamespace

import pytest

from infra.production import install_network as net
from infra.production.compose import manifest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def launcher(tmp_path):
    uname = tmp_path / "uname"
    uname.write_text("#!/bin/sh\necho Linux\n")
    uname.chmod(0o755)
    binary = tmp_path / "docker"
    binary.write_text("""#!/bin/sh
echo "$@" >> "$LOG"
case "$1 $2" in
  'info --format')
    case "$3" in
      *OSType*) echo linux;;
      *OperatingSystem*) echo Debian;;
      *) echo '{}';;
    esac;;
  'image inspect') exit 0;;
  'buildx version') exit "${NO_BUILDX:-0}";;
  'build '*)
    test "$HTTPS_PROXY" = "$EXPECTED" || exit 3
    test "$http_proxy" = "$EXPECTED" || exit 4
    case "$NO_PROXY" in *postgres*git.local*) ;; *) exit 5;; esac;;
  'run '*) cat > /dev/null;;
esac
""")
    binary.chmod(0o755)
    log = tmp_path / "calls"

    def call(*args, **env):
        result = subprocess.run(
            [str(ROOT / "devard"), "docker", *args],
            cwd=ROOT,
            env={
                "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
                "LOG": str(log),
                "DOCKER_HOST": "unix:///var/run/docker.sock",
                "NO_PROXY": "git.local",
                **env,
            },
            input="",
            capture_output=True,
            text=True,
        )
        return result, log.read_text()

    return call


@pytest.mark.parametrize("key", ["DEVARD_PROXY", "https_proxy", "HTTP_PROXY"])
def test_launcher_uses_proxy_names_only(launcher, key, tmp_path):
    proxy = "http://fake:example@proxy.invalid:3128"
    pem = tmp_path / "office root.crt"
    pem.write_text("-----BEGIN CERTIFICATE-----")
    result, calls = launcher(
        "up", "--local", **{key: proxy}, EXPECTED=proxy, DEVARD_PROXY_CA=str(pem)
    )
    assert result.returncode == 0, result.stderr
    assert proxy not in calls + result.stderr + result.stdout
    assert "--build-arg HTTPS_PROXY" in calls and "--secret id=devard_ca" in calls
    assert "devard-executor:local up --local --state /var/lib/devard" in calls
    assert "dst=/run/devard-ca.pem,readonly" in calls
    assert "pull " not in calls


def test_buildx_fallback_uses_pinned_cli(launcher):
    result, calls = launcher("up", NO_BUILDX="1")
    assert result.returncode == 0, result.stderr
    assert "--entrypoint docker" in calls and "docker@sha256:" in calls
    assert "build --build-arg" in calls


def test_doctor_does_not_create_state(launcher):
    result, calls = launcher("doctor")
    assert result.returncode == 0
    assert "--network=none" in calls and "python -" in calls
    assert "/var/lib/devard" not in calls and "build -t" not in calls


def test_rejects_private_key_before_provisioning(launcher, tmp_path):
    pem = tmp_path / "private.pem"
    pem.write_text("-----BEGIN CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----")
    result, calls = launcher("up", DEVARD_PROXY_CA=str(pem))
    assert result.returncode != 0
    assert "public CA" in result.stderr and "build " not in calls


def test_operation_does_not_forward_proxy(launcher):
    result, calls = launcher("status", DEVARD_PROXY_CA="unusable")
    assert result.returncode == 0
    assert "PROXY" not in calls and "build " not in calls


def test_prebuild_keeps_runtime_clean(monkeypatch, tmp_path):
    monkeypatch.setenv("HTTPS_PROXY", "http://never-print-this.invalid:8080")
    monkeypatch.setenv("DEVARD_PROXY_CA", "/srv/example.crt")
    document = manifest(tmp_path)
    calls = []
    monkeypatch.setattr(net.subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=0))
    monkeypatch.setattr(net, "retry", lambda cmd, *args: calls.append(cmd))
    net.prepare_images(document)
    assert len(calls) == 2
    assert all(cmd[1] == "build" and "HTTPS_PROXY" in cmd and "--secret" in cmd for cmd in calls)
    assert "never-print-this" not in str(calls)
    assert "PROXY" not in json.dumps(document)
    assert "DEVARD_PROXY_CA" in net.download_args()
    assert "SSL_CERT_FILE=/run/devard-ca.pem" in net.download_args(grype=True)
    assert "never-print-this" not in str(net.download_args(grype=True))


def test_registry_retries_bounded(monkeypatch):
    calls = []

    def fail(cmd, **kwargs):
        calls.append(cmd)
        raise subprocess.CalledProcessError(1, cmd)

    monkeypatch.setattr(net.subprocess, "run", fail)
    monkeypatch.setattr(net.time, "sleep", lambda *_: None)
    with pytest.raises(SystemExit, match="doctor"):
        net.retry(["docker", "pull", "test"], "Registry", 120)
    assert len(calls) == 3


def test_doctor_redacts_proxy_failure(monkeypatch):
    def fail(*args, **kwargs):
        raise urllib.error.URLError("407 login:example@proxy.invalid")

    monkeypatch.setattr(net.urllib.request, "urlopen", fail)
    assert net.probe("pypi.org/", None) == (False, "proxy authentication required (407)")


def test_fresh_up_resolves_bridge_before_prebuild(tmp_path, monkeypatch):
    import sys

    from infra.production import cli, containers, host_checks

    monkeypatch.setattr(containers, "check_engine_ownership", lambda state: None)
    monkeypatch.setattr(host_checks, "check", lambda info: [])
    monkeypatch.setattr(containers.os, "umask", lambda mode: None)
    monkeypatch.setattr(sys, "argv", ["containers", "up", "--state", str(tmp_path)])
    monkeypatch.setattr(
        containers.subprocess,
        "check_output",
        lambda command: b"{}" if "info" in command else b"172.17.0.1",
    )

    def provision(args):
        assert args.local
        (args.state / "runtime").mkdir()
        (args.state / "runtime/runtime.json").write_text(
            json.dumps({"APPSEC_FRONTEND_URL": "https://devard.localhost"})
        )

    def build(document):
        assert (tmp_path / "starter-host-address").read_text() == "172.17.0.1"
        assert document["services"]["sonar-gateway"]["ports"] == ["172.17.0.1:19090:19090"]
        raise SystemExit("prebuild reached")

    monkeypatch.setattr(cli, "ensure_deployment_state", provision)
    monkeypatch.setattr(net, "prepare_images", build)
    original = Path.stat
    monkeypatch.setattr(
        Path,
        "stat",
        lambda path, *a, **kw: (
            SimpleNamespace(st_gid=1)
            if str(path) == "/var/run/docker.sock"
            else original(path, *a, **kw)
        ),
    )
    with pytest.raises(SystemExit, match="prebuild reached"):
        containers.main()
