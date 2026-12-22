import copy
import hashlib
import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from infra.ops.common import write_private
from infra.production import containers
from infra.production import refresh_databases as feeds
from services.runner.databases import database_path


def metadata(name, path, age, label):
    built = (datetime.now(timezone.utc) - timedelta(hours=age)).isoformat()
    result = {
        "database_built_at": built,
        "database_schema": "2",
        "database_source": "vendor",
        "database_sha256": label * 64,
        "database_path": str(path),
    }
    if name == "osv":
        result["database_built_at"] = "2024-01-01T00:00:00Z"
        result["database_verification"] = {"npm": {"verified_at": built}}
    return result


@pytest.fixture
def installation(tmp_path, monkeypatch):
    state = tmp_path.resolve()
    home = state / "executor"
    config = {"UNRELATED": "unchanged"}
    bundle = {"scanner_version": "1", "additional_scanners": {"checkov": {"keep": True}}}
    for tool in feeds.TOOLS:
        entry = dict(image=feeds.IMAGES[tool], scanner_version="1", rules_sha256="f" * 64)
        entry.update(metadata(tool, home / ("old-" + tool), 76, "a"))
        bundle["additional_scanners"][tool] = entry
        config[f"APPSEC_{tool.upper()}_PROFILE"] = f"/runtime/starter-{tool}.json"
        write_private(state / f"runtime/starter-{tool}.json", entry)
    write_private(home / "profile.json", bundle)
    write_private(state / "runtime/runtime.json", config)

    def prepare(tool):
        def run(profile, root):
            path = root / (tool + "-db-" + "b" * 64)
            path.mkdir()
            (path / "snapshot").write_text("public fixture")
            profile.update(metadata(tool, path, 2, "b"))

        return run

    for name in feeds.TOOLS:
        monkeypatch.setattr(
            feeds, "prepare_" + ("database" if name == "grype" else name), prepare(name)
        )
    monkeypatch.setattr(containers, "check_engine_ownership", lambda state: None)
    monkeypatch.setenv("ASOC_CONTAINER_ENGINE", "docker")
    monkeypatch.delenv("DEVARD_PROXY_CA", raising=False)
    for key in ("DEVARD_EXECUTOR_SCOPE", "DEVARD_WATCHDOG_HEARTBEAT"):
        monkeypatch.setenv(key, "fixture")
    calls = []

    def compose(args, **kwargs):
        assert args[:3] == ["fixture", "exec", "-T"]
        calls.append(args)
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(feeds.subprocess, "run", compose)
    return state, calls


def test_refresh_only_changes_public_feeds_and_preserves_previous_leases(installation):
    state, calls = installation
    raw, old = feeds.load_installation(state)
    worker = state / "executor/profile.json"
    runtime = state / "runtime/runtime.json"
    before = runtime.read_bytes()
    feeds.refresh(state, ["fixture"])
    refreshed, current = feeds.load_installation(state)
    assert runtime.read_bytes() == before
    for path, (data, uid, gid) in raw.items():
        assert refreshed[path][1:] == (uid, gid)
        assert path.stat().st_mode & 0o777 == 0o600
        assert (next(state.glob("profile-backup-*")) / path.name).read_bytes() == data
    assert current["additional_scanners"]["checkov"] == {"keep": True}
    for name in feeds.TOOLS:
        old_profile = old["additional_scanners"][name]
        new = current["additional_scanners"][name]
        assert new["database_sha256"] == "b" * 64
        assert database_path(worker, name, old_profile, old_profile) == old_profile["database_path"]
        request = {**new, "database_path": "/untrusted/mount"}
        path = database_path(worker, name, old_profile, request)
        assert (
            path == new["database_path"]
            and (Path(path) / "snapshot").read_text() == "public fixture"
        )
    assert [c[3] for c in calls] == ["static-runner", "api", "api", "static-runner", "api"]
    feeds.refresh(state, ["fixture"])
    assert refreshed == feeds.load_installation(state)[0]
    assert len(list(state.glob("profile-backup-*"))) == 1


@pytest.mark.parametrize("cause", ["tool", "path", "symlink", "pin", "mode", "engine"])
def test_rejects_substitution_of_profile_or_mount(installation, cause, monkeypatch):
    state, _ = installation
    _, old = feeds.load_installation(state)
    original = old["additional_scanners"]["trivy"]
    feeds.refresh(state, ["fixture"])
    worker = state / "executor/profile.json"
    _, current = feeds.load_installation(state)
    profile = current["additional_scanners"]["trivy"]
    request = copy.deepcopy(profile)
    if cause == "tool":
        profile["image"] = "substituted"
    elif cause == "path":
        profile["database_path"] = str(state)
    elif cause == "symlink":
        path = Path(profile["database_path"])
        path.rename(path.parent / "other")
        path.symlink_to(path.parent / "other")
    elif cause == "engine":
        monkeypatch.setenv("ASOC_CONTAINER_ENGINE", "podman")
    elif cause == "pin":
        request["database_sha256"] = "c" * 64
    write_private(worker, current)
    if cause == "mode":
        worker.chmod(0o644)
    with pytest.raises(ValueError):
        database_path(worker, "trivy", original, request)


@pytest.mark.parametrize("reason", ["vendor", "stale", "idle", "verify", "change", "symlink"])
def test_failure_never_leaves_a_mixed_profile(installation, reason, monkeypatch):
    state, _ = installation
    old, _ = feeds.load_installation(state)
    if reason in {"vendor", "stale", "symlink"}:
        normal = feeds.prepare_osv

        def interrupt(profile, root):
            if reason == "vendor":
                raise ValueError("vendor failed")
            normal(profile, root)
            if reason == "stale":
                profile.update(metadata("osv", profile["database_path"], 26, "b"))
            else:
                (root / "link").symlink_to(state / "runtime")

        monkeypatch.setattr(feeds, "prepare_osv", interrupt)
    if reason in {"idle", "verify"}:

        def fail(args, **kwargs):
            return subprocess.CompletedProcess(args, 22 if reason in args else 0)

        monkeypatch.setattr(feeds.subprocess, "run", fail)
    if reason == "change":
        worker = state / "executor/profile.json"
        write_private(worker, {"different": "operator profile"})
        with pytest.raises(ValueError):
            feeds.publish(state, old, json.loads(old[worker][0]), lambda: None)
        assert json.loads(worker.read_bytes()) == {"different": "operator profile"}
        return
    with pytest.raises((ValueError, SystemExit)):
        feeds.refresh(state, ["fixture"])
    assert feeds.load_installation(state)[0] == old


def test_partial_write_rolls_back_preceding_files(installation, monkeypatch):
    state, _ = installation
    previous, _ = feeds.load_installation(state)
    replace = feeds.replace_config

    def interrupt(path, *args):
        if path == state / "runtime/starter-trivy.json":
            raise OSError("fixture")
        replace(path, *args)

    monkeypatch.setattr(feeds, "replace_config", interrupt)
    with pytest.raises(OSError):
        feeds.refresh(state, ["fixture"])
    assert feeds.load_installation(state)[0] == previous


@pytest.mark.parametrize("corrupt", feeds.TOOLS)
def test_worker_verifies_real_files_before_accepting_the_update(installation, corrupt):
    from scanners.adapters.source_full import LOCKFILES, bundle_digest
    from services.runner.databases import verify_snapshots

    state, _ = installation
    feeds.refresh(state, ["fixture"])
    _, bundle = feeds.load_installation(state)
    p = bundle["additional_scanners"]
    files = {}
    for name, location in (("grype", "6/vulnerability.db"), ("trivy", "db/trivy.db")):
        target = Path(p[name]["database_path"]) / location
        target.parent.mkdir(parents=True)
        target.write_bytes(name.encode())
        p[name]["database_sha256"] = hashlib.sha256(target.read_bytes()).hexdigest()
        files[name] = target
    files["trivy"].with_name("metadata.json").write_text(
        json.dumps({"Version": 2, "UpdatedAt": p["trivy"]["database_built_at"]})
    )
    observed = {}
    for eco in LOCKFILES:
        target = Path(p["osv"]["database_path"]) / "osv-scanner" / eco / "all.zip"
        target.parent.mkdir(parents=True)
        target.write_bytes(eco.encode())
        observed[eco] = hashlib.sha256(target.read_bytes()).hexdigest()
        files["osv"] = target
    p["osv"].update(
        database_schema="osv-ecosystems-zip-v2", database_sha256=bundle_digest(observed)
    )
    worker = state / "executor/profile.json"
    write_private(worker, bundle)
    digests = [p[k]["database_sha256"] for k in feeds.TOOLS]
    verify_snapshots(worker, digests)
    files[corrupt].write_bytes(b"corrupt fixture")
    with pytest.raises(ValueError):
        verify_snapshots(worker, digests)
