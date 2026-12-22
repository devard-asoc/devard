import json
from pathlib import Path

import pytest

from infra.production.compose import manifest
from infra.production.configure import validate
from infra.production.package_release import allowed


def test_shared_control_image_has_one_build_exporter(tmp_path):
    services = manifest(tmp_path)["services"]
    builders = [row["image"] for row in services.values() if "build" in row]
    assert len(builders) == len(set(builders))
    assert "build" in services["api"] and "build" in services["web"]
    for name in ("migrate", "initialize", "orchestrator", "fetcher", "metrics"):
        assert services[name]["image"] == services["api"]["image"]
        assert "build" not in services[name]


def test_snapshot_tmpfs_covers_spool_and_quarantine_inside_existing_memory_limit(tmp_path):
    from core.archive import Limits

    from services.fetcher.git import MAX_DISK

    services = manifest(tmp_path)["services"]
    for name, needed in (
        ("api", 2 * Limits().compressed),
        ("fetcher", MAX_DISK + 3 * Limits().compressed),
    ):
        service = services[name]
        (mount,) = service["tmpfs"]
        assert mount.startswith("/tmp:rw,noexec,nosuid,size=")
        size = int(mount.split("size=")[1].removesuffix("m")) * 1024 * 1024
        assert needed < size < 2 * 1024**3 and service["mem_limit"] == "2g"
        assert service["read_only"] is True
    assert services["orchestrator"]["tmpfs"] == ["/tmp:rw,noexec,nosuid,size=256m"]


def configuration():
    return {
        "domain": "devard.company.test",
        "auth_mode": "oidc",
        "oidc_issuer": "https://sso.company.test/realms/staff",
        "oidc_client_id": "devard",
        "oidc_client_secret": "a-real-placeholder-for-test-only",
        "admin_username": "operator",
        "admin_subject": "immutable-subject",
    }


@pytest.mark.parametrize(
    "field,value",
    [
        ("domain", "127.0.0.1:8000"),
        ("domain", "x\n:80"),
        ("domain", "devard.example.com"),
        ("domain", "devard.localhost"),
        ("domain", "devard.local"),
        ("domain", "127.0.0.1"),
        ("domain", "bad..company.test"),
        ("oidc_issuer", "http://sso.company.test"),
        ("oidc_issuer", "https://a:b@sso.company.test"),
        ("oidc_client_secret", "CHANGE_ME"),
        ("admin_subject", ""),
    ],
)
def test_reject_unsafe_configuration(field, value):
    data = configuration()
    data[field] = value
    with pytest.raises(ValueError):
        validate(data)


def test_private_services_and_persistent_volumes(tmp_path):
    data = manifest(tmp_path)
    assert data["networks"]["backend"]["internal"]
    assert data["networks"]["storage"]["internal"]
    for name, service in data["services"].items():
        assert not service.get("privileged")
        assert "docker.sock" not in json.dumps(service)
        if name != "web":
            assert not service.get("ports")
    api = data["services"]["api"]
    assert api["user"] == "10001:10001" and api["read_only"]
    assert api["cap_drop"] == ["ALL"]
    assert "APPSEC_SECRET_KEY" not in json.dumps(data)
    assert (
        data["services"]["api"]["depends_on"]["initialize"]["condition"]
        == "service_completed_successfully"
    )
    assert {"postgres", "seaweed", "caddy-data"} <= data["volumes"].keys()
    for service in data["services"].values():
        assert "@sha256:" in service["image"] or service["image"].startswith("devard-")


@pytest.mark.parametrize(
    "name",
    [
        ".local/passwords.json",
        "apps/web/node_modules/dependency/index.js",
        "apps/api/__pycache__/x.pyc",
        "state/runtime.json",
        "secret.key",
        ".env.production",
    ],
)
def test_release_excludes_local_state(name):
    assert not allowed(Path(name))


def test_default_password_login_requires_no_oidc():
    assert validate({"domain": "devard.company.test", "admin_username": "admin"})


def test_bootstrap_password_is_hashed_and_generated():
    from django.contrib.auth.hashers import check_password

    from infra.production.configure import bootstrap_admin
    admin, password = bootstrap_admin({"admin_username": "admin"})
    assert len(password) >= 24
    assert password not in str(admin)
    assert check_password(password, admin["password_hash"])


def test_local_and_optional_sso():
    config = configuration()
    config["auth_mode"] = "local"
    del config["admin_subject"]
    assert validate(config)


@pytest.mark.parametrize("password", ["short", "CHANGE_PASSWORD_NOW", "1"*20])
def test_weak_bootstrap_password_rejected(password):
    with pytest.raises(ValueError):
        validate({"domain": "devard.company.test", "admin_username": "admin", "admin_password": password})


def test_temporal_config_path_is_resolved_from_root(tmp_path):
    command = manifest(tmp_path)["services"]["temporal"]["command"]
    assert command[command.index("--root") + 1] == "/"
    assert command[command.index("--config") + 1] == "etc/temporal/config"


@pytest.mark.parametrize('damage', ['none', 'content', 'missing', 'manifest', 'traversal', 'symlink'])
def test_release_verification_checks_content_and_paths(tmp_path, damage):
    import hashlib

    from infra.production.verify_release import verify

    source = tmp_path / 'devard'
    source.write_text('release source')
    manifest = {'devard': hashlib.sha256(source.read_bytes()).hexdigest()}
    if damage == 'traversal':
        manifest['../outside'] = 'a' * 64
    fingerprint = hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()
    (tmp_path / 'SOURCE_MANIFEST.json').write_text(json.dumps(manifest))
    (tmp_path / 'RELEASE.json').write_text(json.dumps({
        'id': 'release-test', 'source_sha256': fingerprint, 'git_commit': 'a' * 40,
    }))
    if damage == 'content':
        source.write_text('changed')
    elif damage == 'missing':
        source.unlink()
    elif damage == 'manifest':
        (tmp_path / 'SOURCE_MANIFEST.json').write_text('{"devard": "wrong"}')
    elif damage == 'symlink':
        original = tmp_path / 'other'
        source.rename(original)
        source.symlink_to(original)
    if damage == 'none':
        assert verify(tmp_path)['verified_files'] == 1
    else:
        with pytest.raises(ValueError):
            verify(tmp_path)


def test_fresh_install_gitlab_configuration_is_readable(tmp_path, settings):
    from core.gitlab import config as read_gitlab

    from infra.production.configure import configure

    configure(tmp_path, {"domain": "devard.company.test", "admin_username": "admin"})
    settings.GITLAB_CONFIG_PATH = tmp_path / "integrations/gitlab.json"
    assert read_gitlab() == {"instances": {}, "credentials": {}}


def test_gitlab_private_dns_is_limited_to_gitlab_clients(tmp_path):
    override = tmp_path / "gitlab-hosts.json"
    override.write_text(json.dumps({"git.company.test": "172.16.1.12"}))
    for name, service in manifest(tmp_path)["services"].items():
        hosts = service.get("extra_hosts", [])
        assert ("git.company.test:172.16.1.12" in hosts) == (name in ("fetcher", "api"))
        if name in ("fetcher", "api"):
            assert "sonar.internal:host-gateway" in hosts


@pytest.mark.parametrize("value", [
    [], {"127.0.0.1": "10.1.1.1"}, {"x\n.invalid": "10.1.1.1"},
    {"devard.localhost": "10.1.1.1"}, {"git.test": "127.0.0.1"},
    {"git.test": "169.254.169.254"}, {"git.test": "8.8.8.8"},
])
def test_gitlab_host_override_rejects_unsafe_values(tmp_path, value):
    (tmp_path / "gitlab-hosts.json").write_text(json.dumps(value))
    with pytest.raises(ValueError):
        manifest(tmp_path)
