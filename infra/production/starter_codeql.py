"""Prepare the verified CodeQL bundle and toolchains for the rootless API runner."""

import hashlib
import json
import platform
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from services.codeql.distribution import BUNDLES, tools_for
from services.codeql.install_toolchains import install
from services.codeql.runtime import IMAGE
from services.containers import process as subprocess


def fetch(url, path, limit, parts=8):
    """Ranged parallel download; one stream when the server lacks byte ranges."""
    from services.runner.runtime import retry

    with urllib.request.urlopen(urllib.request.Request(url, method="HEAD"), timeout=120) as r:
        url, size = r.url, int(r.headers.get("Content-Length") or 0)
        ranged = r.headers.get("Accept-Ranges") == "bytes"
    if size > limit:
        raise ValueError("CodeQL bundle download limit")
    if not ranged or size < parts:
        parts, size = 1, 0
    step = -(-size // parts) if size else 0
    with path.open("wb") as out:
        out.truncate(size)

    def part(start):
        end = min(start + step, size) - 1
        headers = {"Range": f"bytes={start}-{end}"} if size else {}
        with (
            urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=120) as r,
            path.open("r+b") as out,
        ):
            if size and r.status != 206:
                raise ValueError("Byte range ignored")
            out.seek(start)
            written = 0
            while block := r.read(1024 * 1024):
                written += len(block)
                if written > limit:
                    raise ValueError("CodeQL bundle download limit")
                out.write(block)
        if size and written != end - start + 1:
            raise ValueError("Short CodeQL bundle range")

    with ThreadPoolExecutor(parts) as pool:
        list(pool.map(lambda start: retry(part, start), range(0, size, step) if size else [0]))


def prepare(directory):
    from services.runner.runtime import preflight

    architecture = {"aarch64": "arm64", "x86_64": "amd64"}[platform.machine()]
    directory = Path(directory) / "codeql" / architecture
    directory.mkdir(parents=True, exist_ok=True)
    name, digest = BUNDLES[architecture]
    bundle = directory / name
    valid = False
    if bundle.is_file():
        with bundle.open("rb") as source:
            valid = hashlib.file_digest(source, "sha256").hexdigest() == digest
    if not valid:
        temporary = bundle.with_suffix(".part")
        try:
            fetch(
                "https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.5/"
                + name,
                temporary,
                4 * 1024**3,
            )
            with temporary.open("rb") as source:
                if hashlib.file_digest(source, "sha256").hexdigest() != digest:
                    raise ValueError("CodeQL bundle checksum mismatch")
            temporary.replace(bundle)
        finally:
            temporary.unlink(missing_ok=True)
    install(directory, architecture)
    if subprocess.run(["podman", "image", "exists", IMAGE]).returncode:
        subprocess.run(["podman", "pull", IMAGE], check=True, timeout=900)
    profile = {
        "image": IMAGE,
        "platform": "linux/" + architecture,
        "scanner_version": "2.27.5",
        "rules_sha256": digest,
        "license_reviewed": True,
        "bundle_path": str(bundle),
        "toolchains": {k: v[2] for k, v in tools_for(architecture).items()},
    }
    preflight(profile)
    # Files are public tool archives; identity and profile files remain private.
    directory.chmod(0o755)
    for path in directory.iterdir():
        if path.is_file():
            path.chmod(0o444)
    return profile


if __name__ == "__main__":
    import sys

    print(json.dumps(prepare(sys.argv[1])))
