"""Prepare the verified CodeQL bundle and toolchains for the rootless API runner."""

import json
import platform
from pathlib import Path

from services.codeql.archives import fetch_archive
from services.codeql.distribution import BUNDLES, tools_for
from services.codeql.install_toolchains import install
from services.codeql.runtime import IMAGE
from services.containers import process as subprocess


def prepare(directory):
    from services.runner.runtime import preflight

    architecture = {"aarch64": "arm64", "x86_64": "amd64"}[platform.machine()]
    directory = Path(directory) / "codeql" / architecture
    directory.mkdir(parents=True, exist_ok=True)
    name, digest = BUNDLES[architecture]
    bundle = directory / name
    fetch_archive(
        "https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.5/" + name,
        bundle,
        "sha256",
        digest,
    )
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
