"""Create a source release from an explicit allowlist, excluding local state and secrets."""

import argparse
import hashlib
import json
import subprocess
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TREES = [
    "apps/api",
    "apps/web",
    "services",
    "scanners",
    "integrations",
    "packages",
    "infra/ops",
    "infra/production",
    "deploy",
    "docs/deployment",
    "docs/architecture",
]
FILES = [
    "docs/cwe-catalog-license.txt",
    "install.sh",
    "devard",
    "DEPLOYMENT.txt",
    "README.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "THIRD_PARTY.md",
    ".dockerignore",
    "pyproject.toml",
    "uv.lock",
    "requirements.production.txt",
    "package.json",
    "pnpm-lock.yaml",
    "pnpm-workspace.yaml",
]
DENY = {
    ".git",
    ".local",
    ".venv",
    "node_modules",
    "dist",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "state",
}


def allowed(path):
    return (
        not any(p in DENY for p in path.parts)
        and not path.name.startswith(".env")
        and path.suffix not in {".pyc", ".pem", ".key", ".crt"}
        and path.name not in {"config.json", "runtime.json", "admin.json"}
    )


def sources(root=ROOT):
    paths = [root / name for name in FILES]
    for tree in TREES:
        for path in (root / tree).rglob("*"):
            if not allowed(path.relative_to(root)):
                continue
            if path.is_symlink():
                raise ValueError("Symlinks cannot enter a release: " + str(path.relative_to(root)))
            if path.is_file():
                paths.append(path)
    for name in ["production-release.md", "operations.md"]:
        paths.append(root / "docs/runbooks" / name)
    return sorted(set(paths))


def build(output):
    paths = sources()
    tracked = set(subprocess.check_output(["git", "ls-files"], cwd=ROOT, text=True).splitlines())
    relative = [str(p.relative_to(ROOT)) for p in paths]
    if any(name not in tracked for name in relative):
        raise ValueError("Commit all release sources before packaging")
    subprocess.run(
        ["git", "diff", "--exit-code", "HEAD", "--", *relative],
        cwd=ROOT,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    git_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    hashes = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    fingerprint = hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()
    now = datetime.now(timezone.utc)
    release = "devard-" + now.strftime("%Y%m%d") + "-" + fingerprint[:12]
    output.mkdir(parents=True, exist_ok=True)
    archive = output / (release + ".tar.gz")
    if archive.exists():
        raise ValueError("Release already exists; never overwrite an existing archive")
    with tempfile.TemporaryDirectory(prefix="devard-release-") as temp:
        staging = Path(temp)
        metadata = {
            "id": release,
            "git_commit": git_commit,
            "created_at": now.isoformat(),
            "source_sha256": fingerprint,
            "status": "production-deployment-candidate",
            "credentials_included": False,
        }
        (staging / "RELEASE.json").write_text(json.dumps(metadata, indent=2) + "\n")
        (staging / "SOURCE_MANIFEST.json").write_text(json.dumps(hashes, indent=2) + "\n")
        with tarfile.open(archive, "w:gz") as tar:
            for path, name in [(p, str(p.relative_to(ROOT))) for p in paths] + [
                (staging / n, n) for n in ["RELEASE.json", "SOURCE_MANIFEST.json"]
            ]:
                info = tar.gettarinfo(str(path), arcname=release + "/" + name)
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mtime = int(now.timestamp())
                info.mode = (
                    0o755
                    if name in {"devard", "deploy/docker/devard-docker", "deploy/single-host/start"}
                    else 0o644
                )
                with path.open("rb") as stream:
                    tar.addfile(info, stream)
        with tarfile.open(archive) as tar:
            members = tar.getmembers()
            assert all(
                m.isfile()
                and not m.issym()
                and allowed(Path(m.name))
                and ".." not in Path(m.name).parts
                for m in members
            )
            for relative, digest in hashes.items():
                assert (
                    hashlib.sha256(tar.extractfile(release + "/" + relative).read()).hexdigest()
                    == digest
                )
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (output / (archive.name + ".sha256")).write_text(digest + "  " + archive.name + "\n")
    (output / "README.txt").write_text(
        "Devard production deployment candidate\n\nVerify: shasum -a 256 -c "
        + archive.name
        + ".sha256\nExtract: tar -xzf "
        + archive.name
        + "\nRead: "
        + release
        + "/DEPLOYMENT.txt\nDocumentation: "
        + release
        + "/docs/deployment/containers.md\nNo credentials or local database included.\n"
        "From the extracted directory, check connectivity with ./devard docker doctor\n"
        "Local access only: ./devard docker up\n"
        "Server with DNS: ./devard docker up --domain YOUR_HOSTNAME\n"
    )
    print(
        json.dumps(
            {
                "archive": str(archive),
                "sha256": digest,
                "files": len(paths),
                "bytes": archive.stat().st_size,
            }
        )
    )
    return archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "production-release")
    build(parser.parse_args().output)
