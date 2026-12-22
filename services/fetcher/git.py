"""Bounded, credential-isolated Git fetch. Export blobs directly; never checkout/build."""

import base64
import os
import re
import signal
import stat
import subprocess
import time
import zipfile
from pathlib import Path

from core.archive import InvalidArchive, Limits, inspect_zip, safe_path
from core.gitlab import SHA, FetchError

MAX_DISK = 512 * 1024 * 1024
GIT_TIMEOUT = 90


def git_env(root, b):
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(root),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "http." + b["url"] + "/.extraHeader",
        "GIT_CONFIG_VALUE_0": "Authorization: Basic "
        + base64.b64encode(("oauth2:" + b["token"]).encode()).decode(),
        "GIT_LFS_SKIP_SMUDGE": "1",
        "LC_ALL": "C",
    }
    # Preserve the operator-provided CA, but never inherit TLS-disable or proxy settings.
    ca = os.environ.get("GIT_SSL_CAINFO") or os.environ.get("REQUESTS_CA_BUNDLE")
    if ca:
        env["GIT_SSL_CAINFO"] = ca
    return env


def workspace_size(root):
    """Git rotates temporary files during fetch. Measure each regular file once."""
    size = 0
    for path in root.rglob("*"):
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISREG(info.st_mode):
            size += info.st_size
    return size


def command(root, args, env, check=lambda: None, output=False):
    argv = [
        "git",
        "-c",
        "core.hooksPath=" + os.devnull,
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
        "-c",
        "protocol.http.allow=always",
        "-c",
        "http.followRedirects=false",
        "-c",
        "credential.helper=",
        "-c",
        "submodule.recurse=false",
        "-c",
        "gc.auto=0",
        *args,
    ]
    # Output is bounded in a private file, never printed or appended to application logs.
    with (root / "command-output").open("w+b") as target:
        proc = subprocess.Popen(
            argv,
            cwd=root / "repo",
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=target if output else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        deadline = time.monotonic() + GIT_TIMEOUT
        try:
            while proc.poll() is None:
                check()
                if workspace_size(root) > MAX_DISK or time.monotonic() > deadline:
                    raise FetchError("fetch_resource_limit")
                time.sleep(0.2)
            if workspace_size(root) > MAX_DISK:
                raise FetchError("fetch_resource_limit")
            if proc.returncode:
                raise FetchError("git_fetch_failed")
            if output:
                if target.tell() > 32 * 1024 * 1024:
                    raise FetchError("git_tree_limit")
                target.seek(0)
                return target.read()
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()


def export(root, b, path, sha, check=lambda: None, *, review_ref=None):
    if review_ref is not None and not re.fullmatch(
        r"refs/merge-requests/[1-9][0-9]*/(head|merge|train)", review_ref
    ):
        raise FetchError("mr_context_changed")
    if not SHA.fullmatch(sha):
        raise FetchError("commit_invalid")
    root = Path(root)
    (root / "repo").mkdir()
    env = git_env(root, b)
    command(root, ["init", "--quiet"], env, check)
    command(
        root,
        [
            "fetch",
            "--quiet",
            "--depth=1",
            "--no-tags",
            "--no-recurse-submodules",
            b["url"] + "/" + path + ".git",
            review_ref or sha,
        ],
        env,
        check,
    )
    actual = command(root, ["rev-parse", "FETCH_HEAD^{commit}"], env, check, True).decode().strip()
    if actual != sha:
        raise FetchError("commit_mismatch")
    tree = command(root, ["rev-parse", sha + "^{tree}"], env, check, True).decode().strip()
    entries = command(root, ["ls-tree", "-rlz", "--full-tree", sha], env, check, True).split(b"\0")
    if len(entries) > Limits().files + 1:
        raise FetchError("git_tree_limit")
    rows = []
    total = 0
    for entry in entries:
        if not entry:
            continue
        try:
            header, raw = entry.split(b"\t", 1)
            mode, kind, oid, size = header.split()
            name = safe_path(raw.decode("utf-8"))
            if mode not in {b"100644", b"100755"} or kind != b"blob":
                raise FetchError("links_or_submodules_disabled")
            size = int(size)
            if name == ".gitmodules":
                raise FetchError("submodules_disabled")
            if name != raw.decode("utf-8") or len(name.split("/")) > Limits().depth:
                raise ValueError()
            total += size
            if total > Limits().compressed:
                raise FetchError("snapshot_size_limit")
            rows.append((name, oid.decode(), size))
        except (ValueError, UnicodeError, InvalidArchive):
            raise FetchError("git_tree_invalid") from None
    # Credentials are absent from blob exporter processes, and only exported source enters ZIP.
    env = {
        k: v
        for k, v in env.items()
        if not k.startswith("GIT_CONFIG_KEY_") and not k.startswith("GIT_CONFIG_VALUE_")
    }
    env["GIT_CONFIG_COUNT"] = "0"
    destination = root / "snapshot.zip"
    with zipfile.ZipFile(destination, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, oid, size in rows:
            check()
            # Stream one blob to a private temporary file; no checkout filters or git attributes.
            with (root / "blob").open("w+b") as blob:
                proc = subprocess.run(
                    ["git", "cat-file", "blob", oid],
                    cwd=root / "repo",
                    env=env,
                    stdout=blob,
                    stderr=subprocess.DEVNULL,
                    timeout=15,
                    check=False,
                )
                if proc.returncode or blob.tell() != size:
                    raise FetchError("git_blob_invalid")
                blob.seek(0)
                if blob.read(64).startswith(b"version https://git-lfs.github.com/spec/v1"):
                    raise FetchError("lfs_disabled")
                blob.seek(0)
                with archive.open(name, "w") as output:
                    while chunk := blob.read(65536):
                        output.write(chunk)
            if destination.stat().st_size > Limits().compressed:
                raise FetchError("snapshot_size_limit")
    try:
        inspect_zip(destination)
    except InvalidArchive:
        raise FetchError("snapshot_invalid") from None
    return destination, tree
