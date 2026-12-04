"""Portable appliance boundaries and source/credential persistence."""

import json
import subprocess
from argparse import Namespace
from pathlib import Path

import pytest

from deploy.appliance import entry
from deploy.appliance.prepare import BASES


@pytest.mark.parametrize("arch", ["x86_64", "aarch64"])
def test_guest_runs_without_hardware_or_host_engine(arch):
    args = entry.qemu_args(arch, 16384, 4, "tcg")
    assert args[0] == "qemu-system-" + arch
    assert args[args.index("-accel") + 1] == "tcg"
    netdev = args[args.index("-netdev") + 1]
    assert "hostfwd=tcp:127.0.0.1:2222-:22" in netdev
    assert "0.0.0.0" not in netdev
    assert all("/dev/kvm" not in arg and "docker.sock" not in arg for arg in args)
    assert any("/state/system.qcow2" in arg for arg in args)
    assert arch in BASES and len(BASES[arch][1]) == 64


def test_config_survives_restart_and_refuses_implicit_migration(tmp_path, monkeypatch):
    monkeypatch.setattr(entry, "STATE", tmp_path)
    monkeypatch.setenv("DEVARD_DOMAIN", "devard.company.test")
    monkeypatch.delenv("DEVARD_ADMIN_USERNAME", raising=False)
    config = entry.configuration()
    before = (tmp_path / "configuration.json").read_bytes()
    monkeypatch.delenv("DEVARD_DOMAIN")
    assert entry.configuration() == config
    assert (tmp_path / "configuration.json").read_bytes() == before
    monkeypatch.setenv("DEVARD_DOMAIN", "another.company.test")
    with pytest.raises(ValueError, match="migrate explicitly"):
        entry.configuration()
    assert (tmp_path / "configuration.json").read_bytes() == before


def test_invalid_domain_never_becomes_guest_script(tmp_path, monkeypatch):
    monkeypatch.setattr(entry, "STATE", tmp_path)
    monkeypatch.setenv("DEVARD_DOMAIN", "devard.test\n$(touch /tmp/injected)")
    monkeypatch.delenv("DEVARD_ADMIN_USERNAME", raising=False)
    with pytest.raises(ValueError):
        entry.configuration()
    assert not (tmp_path / "configuration.json").exists()


def test_seed_has_only_key_authentication():
    data = entry.seed({}, "ssh-ed25519 AAAA fixture")
    assert data["ssh_pwauth"] is False and data["disable_root"] is True
    assert data["users"][0]["lock_passwd"] is True
    assert data["users"][0]["ssh_authorized_keys"] == ["ssh-ed25519 AAAA fixture"]
    assert "passwd" not in data["users"][0]


def test_guest_install_retains_all_scanners_and_fails_closed():
    script = entry.guest_script(
        {"domain": "devard.company.test", "admin_username": "admin"}, {"source_sha256": "a" * 64}
    )
    assert "sha256sum -c -" in script
    assert "sh deploy/single-host/start --domain" in script
    assert "--control-plane-only" not in script
    assert script.index("sha256sum -c -") < script.index("tar -xzf")
    assert "trap 'printf \"failed" in script
    assert script.index("sh deploy/single-host/start") < script.index("printf 'ready")
    subprocess.run(["sh", "-n"], input=script, text=True, check=True)


def test_status_requires_current_install_and_live_https(monkeypatch):
    monkeypatch.setattr(entry, "configuration", lambda: {"domain": "devard.company.test"})
    original = Path.read_text
    monkeypatch.setattr(
        Path,
        "read_text",
        lambda p, **kw: (
            json.dumps({"source_sha256": "new"})
            if p.name == "appliance-build.json"
            else original(p, **kw)
        ),
    )
    calls = []

    def ssh(*args, **kwargs):
        calls.append(args)
        return Namespace(stdout=b"old\n")

    monkeypatch.setattr(entry, "ssh", ssh)
    with pytest.raises(RuntimeError, match="not completed"):
        entry.status()
    assert len(calls) == 1


def test_long_lived_container_has_no_host_authority():
    root = Path(__file__).resolve().parents[2]
    script = (root / "deploy/appliance/start").read_text()
    run = script.split("  docker run -d", 1)[1]
    assert "--privileged" not in run and "docker.sock" not in run
    assert "type=bind" not in run and "/sys/fs/cgroup" not in run
    assert "--cap-drop ALL" in run and "no-new-privileges:true" in run
    assert "type=volume" in run
    assert "--publish 80:8080 --publish 443:8443" in run
    assert "--publish 2222" not in run
    assert "USER 10001:10001" in (root / "deploy/appliance/Dockerfile").read_text()
    for name in ("install.sh", "devard", "deploy/appliance/start"):
        subprocess.run(["sh", "-n", str(root / name)], check=True)


def test_retry_attaches_to_active_install_and_reports_failure(monkeypatch):
    calls = []
    states = iter(
        [b"ActiveState=activating\nSubState=start\n", b"ActiveState=failed\nResult=exit-code\n"]
    )

    def ssh(*args, **kwargs):
        calls.append(args)
        if args[:3] == ("sudo", "systemctl", "show"):
            return Namespace(stdout=next(states))
        return Namespace(stdout=b"")

    monkeypatch.setattr(entry, "ssh", ssh)
    monkeypatch.setattr(entry.time, "sleep", lambda _: None)
    with pytest.raises(RuntimeError, match="installation failed"):
        entry.install()
    assert not any("systemd-run" in args or "curl" in args for args in calls)


def test_previous_success_does_not_skip_new_install(monkeypatch):
    calls = []
    states = iter(
        [b"ActiveState=active\nSubState=exited\n", b"ActiveState=active\nResult=success\n"]
    )

    def ssh(*args, **kwargs):
        calls.append(args)
        if args[:3] == ("sudo", "systemctl", "show"):
            return Namespace(stdout=next(states))
        return Namespace(stdout=b"")

    verified = []
    monkeypatch.setattr(entry, "ssh", ssh)
    monkeypatch.setattr(entry.time, "sleep", lambda _: None)
    monkeypatch.setattr(entry, "status", lambda: verified.append(True))
    entry.install()
    run = next(args for args in calls if "systemd-run" in args)
    assert "--no-block" in run
    assert any(args[:3] == ("sudo", "systemctl", "stop") for args in calls)
    assert verified == [True]
