import json
from argparse import Namespace

import pytest

from infra.ops.runtime_policy import validate_runtime
from infra.production import cli, compose, configure, host_checks


def test_local_installation_is_https_loopback_and_retains_state(tmp_path, monkeypatch):
    monkeypatch.setattr(configure.os, "chown", lambda *args: None)
    args = Namespace(
        state=tmp_path,
        config=tmp_path / "absent.json",
        action="deploy",
        domain=None,
        admin_username=None,
        local=True,
    )
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    cli.ensure_deployment_state(args)
    runtime_file = tmp_path / "runtime/runtime.json"
    original = runtime_file.read_bytes()
    cli.ensure_deployment_state(args)
    assert runtime_file.read_bytes() == original
    runtime = json.loads(original)
    runtime["PGSSLROOTCERT"] = str(tmp_path / "runtime/ca.crt")
    validate_runtime(runtime)
    assert runtime["APPSEC_FRONTEND_URL"] == "https://devard.localhost"
    web = compose.manifest(tmp_path)["services"]["web"]
    assert web["ports"] == ["127.0.0.1:80:80", "127.0.0.1:443:443"]
    assert web["networks"]["outbound"]["aliases"] == ["devard.localhost"]
    assert "tls /web-tls/tls.crt /web-tls/tls.key" in (tmp_path / "Caddyfile").read_text()
    assert (tmp_path / "web-tls/tls.key").stat().st_mode & 0o077 == 0
    for key, value in [
        ("APPSEC_FRONTEND_URL", "https://outside.internal"),
        ("APPSEC_SECURE_COOKIES", "0"),
    ]:
        with pytest.raises(ValueError):
            validate_runtime({**runtime, key: value})
    with pytest.raises(ValueError):
        validate_runtime({**runtime, "DEVARD_LOCAL_INSTALLATION": "0"})


def test_local_cannot_silently_replace_server_or_arbitrary_domain(tmp_path):
    args = Namespace(
        state=tmp_path,
        config=tmp_path / "missing",
        action="deploy",
        local=True,
        domain=None,
        admin_username=None,
    )
    (tmp_path / "runtime").mkdir()
    (tmp_path / "runtime/runtime.json").write_text(
        json.dumps({"APPSEC_FRONTEND_URL": "https://prod.company.test"})
    )
    with pytest.raises(ValueError, match="cannot be changed"):
        cli.ensure_deployment_state(args)
    for domain in ["prod.company.test", "localhost", "127.0.0.1", "devard.localhost:8443"]:
        with pytest.raises(ValueError):
            configure.validate(
                {"local_installation": True, "domain": domain, "admin_username": "admin"}
            )


def test_host_preflight_rejects_unenforced_limits_and_wrong_architecture(monkeypatch):
    monkeypatch.setattr(host_checks.platform, "machine", lambda: "aarch64")
    info = {
        "OSType": "linux",
        "CgroupVersion": "2",
        "Architecture": "aarch64",
        "MemTotal": 20 * 1024**3,
        "NCPU": 8,
        "MemoryLimit": True,
        "PidsLimit": True,
        "CpuCfsQuota": True,
        "SecurityOptions": ["name=seccomp,profile=builtin"],
    }
    assert host_checks.check(info, 524288) == []
    for key, value in [
        ("Architecture", "riscv64"),
        ("Architecture", "x86_64"),
        ("OSType", "windows"),
        ("CgroupVersion", "1"),
        ("MemoryLimit", False),
        ("PidsLimit", False),
        ("CpuCfsQuota", False),
        ("SecurityOptions", []),
        ("MemTotal", 4 * 1024**3),
    ]:
        with pytest.raises(ValueError):
            host_checks.check({**info, key: value}, 524288)
    with pytest.raises(ValueError, match="vm.max_map_count"):
        host_checks.check(info, 65530)


def test_staged_source_preserves_release_and_never_overwrites_ready_version(tmp_path):
    from infra.production.stage_source import stage

    source = tmp_path / "source"
    source.mkdir()
    (source / "devard").write_text("launcher")
    dest = tmp_path / "dest"
    dest.mkdir()
    release = json.dumps({"id": "0.2.0-rc.1"})
    stage(source, dest, release)
    assert json.loads((dest / "RELEASE.json").read_text())["id"] == "0.2.0-rc.1"
    (source / "devard").write_text("changed")
    stage(source, dest, release)
    assert (dest / "devard").read_text() == "launcher"
    with pytest.raises(ValueError):
        stage(source, dest, json.dumps({"id": "different"}))
