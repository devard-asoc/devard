import zipfile

import pytest
from core.gitlab import FetchError, allowed_ref

from services.fetcher.git import export, git_env, workspace_size
from tests.gitlab_fixture import git
from tests.gitlab_fixture import gitlab_server as gitlab_server


def b(server):
    return {"url": server.url, "token": server.token}


def test_workspace_counts_live_files_and_ignores_rotated_locks(tmp_path, monkeypatch):
    live = tmp_path / "live"
    live.write_bytes(b"blob")
    link = tmp_path / "link"
    link.symlink_to(live)
    monkeypatch.setattr(type(tmp_path), "rglob", lambda *args: [tmp_path / "gone", link, live])
    assert workspace_size(tmp_path) == 4


def test_workspace_does_not_swallow_io_errors(tmp_path, monkeypatch):
    def fail(*args):
        raise PermissionError()

    (tmp_path / "live").write_bytes(b"blob")
    monkeypatch.setattr(type(tmp_path), "lstat", fail)
    with pytest.raises(PermissionError):
        workspace_size(tmp_path)


def test_real_git_fetch_exports_exact_sha_without_export_ignore(tmp_path, gitlab_server):
    s = gitlab_server
    (s.source / "demo.py").write_text('print("new HEAD")\n')
    git(s.source, "add", ".")
    git(s.source, "commit", "-m", "second")
    git(s.source, "push", str(s.bare), "main")
    root = tmp_path / "fetch"
    root.mkdir()
    path, tree = export(root, b(s), "org/repo", s.first)
    assert len(tree) == 40
    with zipfile.ZipFile(path) as archive:
        assert archive.read("demo.py") == b"eval(value)\n"
        assert archive.read("hidden.txt") == b"must remain in snapshot\n"
        assert not any(name.startswith(".git/") for name in archive.namelist())
    config = (root / "repo/.git/config").read_text()
    assert s.token not in config and "extraHeader" not in config
    assert s.token not in str(git_env(root, b(s))["PATH"])


def test_git_export_rejects_symlinks_and_lfs(tmp_path, gitlab_server):
    s = gitlab_server
    (s.source / "link").symlink_to("/etc/passwd")
    git(s.source, "add", ".")
    git(s.source, "commit", "-m", "link")
    git(s.source, "push", str(s.bare), "main")
    root = tmp_path / "fetch"
    root.mkdir()
    with pytest.raises(FetchError, match="links_or_submodules_disabled"):
        export(root, b(s), "org/repo", git(s.source, "rev-parse", "HEAD"))
    (s.source / "link").unlink()
    (s.source / "large.bin").write_text(
        "version https://git-lfs.github.com/spec/v1\noid sha256:" + "a" * 64 + "\nsize 123\n"
    )
    git(s.source, "add", "-A")
    git(s.source, "commit", "-m", "lfs")
    git(s.source, "push", str(s.bare), "main")
    other = tmp_path / "other"
    other.mkdir()
    with pytest.raises(FetchError, match="lfs_disabled"):
        export(other, b(s), "org/repo", git(s.source, "rev-parse", "HEAD"))


def test_ref_scope_does_not_accept_options_or_revisions():
    assert allowed_ref("release/1.0", ["main", "release/*"])
    for ref in [
        "--upload-pack=evil",
        "main~1",
        "main..other",
        "main@{0}",
        "file:///tmp/repo",
        "main.lock",
    ]:
        assert not allowed_ref(ref, ["*"])
    assert not allowed_ref("develop", ["main"])


def test_provisioning_keeps_token_out_of_arguments_output_and_private_file(tmp_path):
    import json
    import stat
    import subprocess
    import sys

    token = "fixture-provisioning-token"
    private = tmp_path / "token"
    private.write_text(token)
    private.chmod(0o600)
    config = tmp_path / "gitlab.json"
    argv = [
        sys.executable,
        "infra/dev/configure_gitlab.py",
        "--instance",
        "corp",
        "--url",
        "https://gitlab.example.invalid",
        "--project",
        "00000000-0000-4000-8000-000000000001",
        "--remote-project",
        "7",
        "--secret-ref",
        "repo",
        "--allowed-ref",
        "main",
        "--token-file",
        str(private),
        "--config",
        str(config),
    ]
    result = subprocess.run(argv, check=True, capture_output=True, text=True)
    assert token not in str(argv) and token not in result.stdout + result.stderr
    assert stat.S_IMODE(config.stat().st_mode) == 0o600
    assert json.loads(config.read_text())["credentials"]["repo"]["allowed_refs"] == ["main"]
    repeated = subprocess.run(argv, capture_output=True, text=True)
    assert repeated.returncode != 0 and token not in repeated.stderr


def test_fetch_preserves_private_ca_without_unsafe_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "/runtime/corporate-ca.pem")
    monkeypatch.delenv("GIT_SSL_CAINFO", raising=False)
    monkeypatch.setenv("GIT_SSL_NO_VERIFY", "1")
    monkeypatch.setenv("HTTPS_PROXY", "http://untrusted.invalid")
    env = git_env(tmp_path, {"url": "https://gitlab.internal", "token": "test-token"})
    assert env["GIT_SSL_CAINFO"] == "/runtime/corporate-ca.pem"
    assert "GIT_SSL_NO_VERIFY" not in env and "HTTPS_PROXY" not in env
    monkeypatch.setenv("GIT_SSL_CAINFO", "/runtime/git-ca.pem")
    assert git_env(tmp_path, {"url": "https://gitlab.internal", "token": "test-token"})["GIT_SSL_CAINFO"] == "/runtime/git-ca.pem"


@pytest.mark.parametrize('ca', ['', '/runtime/corporate-ca.pem'])
def test_gitlab_api_uses_ca_without_environment_proxy(monkeypatch, ca):
    from unittest.mock import MagicMock

    from core import gitlab
    monkeypatch.setenv('REQUESTS_CA_BUNDLE', ca)
    session = MagicMock()
    session.__enter__.return_value = session
    response = session.get.return_value.__enter__.return_value
    response.status_code = 200
    response.iter_content.return_value = [b'{"id": 1}']
    monkeypatch.setattr(gitlab.requests, 'Session', lambda: session)
    assert gitlab.get({'url': 'https://gitlab.internal', 'project_id': 1, 'token': 'secret'}, '') == {'id': 1}
    assert session.trust_env is False
    assert session.verify == (ca or True)
