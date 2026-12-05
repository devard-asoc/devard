"""Install DAST tools only. Destination approval is never inferred from installation."""

import hashlib
import importlib.metadata
import importlib.util
import json
import platform
import shutil
import tarfile
import tempfile
import uuid
from pathlib import Path

from infra.production.starter_databases import download
from services.containers import process as subprocess

IMAGES = {
    "nuclei": "docker.io/projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb",
    "zap": "docker.io/zaproxy/zap-stable@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af",
    "nikto": "ghcr.io/sullo/nikto@sha256:f65dd97be358e8260d97a00e784c05c5f37d2ed69b9a9611b14d3889c2b54efa",
}
TEMPLATES = "1ad258956016afba455d4284539812eb24be690a"
TEMPLATE_CACHE_SHA = "a880710197187d6541ffee5ec64265c33e1616e0fd377b87b76bdaf5ac1a20d0"
ROOT = Path(__file__).resolve().parents[2]


def prepare(directory):
    from services.runner.runtime import preflight

    architecture = {"aarch64": "arm64", "x86_64": "amd64"}[platform.machine()]
    for image in IMAGES.values():
        if subprocess.run(["podman", "image", "exists", image]).returncode:
            subprocess.run(["podman", "pull", image], check=True, timeout=900)
        preflight({"image": image, "platform": "linux/" + architecture})
    # The installer venv was populated with --require-hashes. Reuse its native
    # abi3 runtime for approved Postman scripts inside the isolated ZAP container.
    if importlib.metadata.version("quickjs-ng") != "0.18.0.2":
        raise ValueError("Unexpected Postman runtime version")
    script_root = Path.home() / ".local/share/appsec/dast-js-linux"
    files = {}
    for module, filename in {
        "_quickjs": "_quickjs.abi3.so",
        "quickjs": "quickjs/__init__.py",
    }.items():
        source = Path(importlib.util.find_spec(module).origin)
        destination = script_root / filename
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
        files[filename] = hashlib.sha256(destination.read_bytes()).hexdigest()
    (script_root / "manifest.json").write_text(json.dumps({"version": "0.18.0.2", "files": files}))
    result = {}
    for scanner, version in {"zap": "2.17.0", "nuclei": "3.11.1", "nikto": "2.6.1"}.items():
        profile = {
            "image": IMAGES[scanner],
            "platform": "linux/" + architecture,
            "scanner_version": version,
            "license_reviewed": True,
            "rules_sha256": hashlib.sha256(
                (
                    ROOT
                    / "scanners/adapters"
                    / scanner
                    / (
                        "headers.json"
                        if scanner == "nuclei"
                        else "active.json"
                        if scanner == "nikto"
                        else "baseline.json"
                    )
                ).read_bytes()
            ).hexdigest(),
        }
        active = {
            **profile,
            "image": IMAGES["zap"],
            "timeout_seconds": 1800,
            "rules_sha256": hashlib.sha256(
                (ROOT / "scanners/adapters" / scanner / "active.json").read_bytes()
            ).hexdigest(),
        }
        if scanner in {"nuclei", "nikto"}:
            target = Path(directory) / ("dast-" + scanner + "-" + uuid.uuid4().hex)
            engine = target / "engine"
            engine.mkdir(parents=True)
            name = "devard-export-" + uuid.uuid4().hex
            subprocess.run(
                ["podman", "create", "--name", name, "--network=none", IMAGES[scanner]],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            try:
                source = ":/usr/local/bin/nuclei" if scanner == "nuclei" else ":/opt/nikto/."
                subprocess.run(
                    [
                        "podman",
                        "cp",
                        name + source,
                        str(engine / "nuclei" if scanner == "nuclei" else engine),
                    ],
                    check=True,
                )
                if scanner == "nikto":
                    (engine / "perl/XML").mkdir(parents=True)
                    subprocess.run(
                        [
                            "podman",
                            "cp",
                            name + ":/usr/share/perl5/vendor_perl/XML/Writer.pm",
                            str(engine / "perl/XML/Writer.pm"),
                        ],
                        check=True,
                    )
            finally:
                subprocess.run(["podman", "rm", name], check=True, stdout=subprocess.DEVNULL)
            groups = {}
            if scanner == "nuclei":
                with tempfile.TemporaryDirectory(dir=directory) as tmp:
                    cached = Path(directory) / ("nuclei-templates-" + TEMPLATES + ".tar.gz")
                    if (
                        cached.is_file()
                        and hashlib.sha256(cached.read_bytes()).hexdigest() == TEMPLATE_CACHE_SHA
                    ):
                        # Optional public artifact cache, produced by git archive of
                        # the pinned commit. Never trust an unverified local archive.
                        archive = cached
                    else:
                        archive = Path(tmp) / "templates.tar.gz"
                        download(
                            "https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/"
                            + TEMPLATES,
                            archive,
                            limit=128 * 1024**2,
                        )
                    with tarfile.open(archive) as tar:
                        total = 0
                        for member in tar:
                            path = Path(*Path(member.name).parts[1:])
                            if (
                                not member.isfile()
                                or path.is_absolute()
                                or ".." in path.parts
                                or not path.parts
                                or path.parts[0] not in {"http", "helpers", "LICENSE.md", "NOTICE"}
                            ):
                                continue
                            total += member.size
                            if member.size > 16 * 1024**2 or total > 512 * 1024**2:
                                raise ValueError("Nuclei template archive limit")
                            dest = engine / "templates" / path
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            dest.write_bytes(tar.extractfile(member).read())
                            if (
                                len(path.parts) > 2
                                and path.parts[0] == "http"
                                and path.suffix == ".yaml"
                            ):
                                groups[path.parts[1]] = groups.get(path.parts[1], 0) + 1
                active.update(
                    template_groups=sorted(groups),
                    group_counts=groups,
                    rule_count=sum(groups.values()),
                )
            files = {}
            for path in sorted(engine.rglob("*")):
                if path.is_symlink():
                    raise ValueError("Unexpected DAST engine symlink")
                if path.is_file():
                    files[str(path.relative_to(engine))] = hashlib.sha256(
                        path.read_bytes()
                    ).hexdigest()
                    path.chmod(0o755 if path.name == "nuclei" else 0o444)
                elif path.is_dir():
                    path.chmod(0o755)
            engine.chmod(0o755)
            target.chmod(0o755)
            digest = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
            (target / "manifest.json").write_text(json.dumps({"files": files}))
            (target / "manifest.json").chmod(0o444)
            active.update(
                engine_path=str(target), engine_sha256=digest, engine_source=IMAGES[scanner]
            )
        if scanner == "nuclei":
            # Target/API scope enforcement requires the controlled request adapter
            # even for baseline checks; raw Nuclei cannot enforce these boundaries.
            result[scanner] = {
                **active,
                "rules_sha256": profile["rules_sha256"],
                "controlled_baseline": True,
                "active": active,
            }
        else:
            result[scanner] = active if scanner == "nikto" else {**profile, "active": active}
    return {"scanners": result, "runtime_image": IMAGES["zap"]}
