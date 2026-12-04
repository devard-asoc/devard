"""Build a checksum-verified guest base and a source allowlist, without developer state."""

import hashlib
import json
import platform
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

BASES = {
    "x86_64": ("amd64", "406630c08b5e545fcc7209854b129d47e3af822db128c9f19336593b5a2d3fe0"),
    "aarch64": ("arm64", "3dc8370d923978d4b610fa7964d1b36ba040eefb43198809ca5bc8ac51777b18"),
}


def base():
    architecture, expected = BASES[platform.machine()]
    url = (
        "https://cloud-images.ubuntu.com/minimal/releases/noble/release-20261105/"
        f"ubuntu-24.04-minimal-cloudimg-{architecture}.img"
    )
    target = ROOT / "guest-base.qcow2"
    with urllib.request.urlopen(url, timeout=120) as response, target.open("wb") as output:
        size = 0
        while chunk := response.read(1024 * 1024):
            size += len(chunk)
            if size > 2 * 1024**3:
                raise ValueError("Guest image exceeds download limit")
            output.write(chunk)
    with target.open("rb") as image:
        if hashlib.file_digest(image, "sha256").hexdigest() != expected:
            raise ValueError("Guest image checksum mismatch")


def source():
    sys.path.insert(0, str(ROOT))
    from infra.production.package_release import sources

    architecture, expected = BASES[platform.machine()]
    with tarfile.open(ROOT / "source.tar.gz", "w:gz") as archive:
        for path in sources():
            if path.is_file():
                archive.add(path, arcname=str(path.relative_to(ROOT)), recursive=False)
    with (ROOT / "source.tar.gz").open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    (ROOT / "appliance-build.json").write_text(
        json.dumps(
            {"source_sha256": digest, "guest_sha256": expected, "architecture": architecture}
        )
    )


if __name__ == "__main__":
    # Separate steps keep the guest download cached across source changes.
    {"base": base, "source": source}[sys.argv[1]]()
