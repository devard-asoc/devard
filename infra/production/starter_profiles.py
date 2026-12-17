"""Prepare immutable starter scanner profiles under the unprivileged runner account."""

import hashlib
import json
import os
import platform
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from services.containers import process as subprocess

IMAGES = {
    "trivy": "docker.io/aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb",
    "osv": "ghcr.io/google/osv-scanner@sha256:bf249317dcf838cf9e47f370cfd4dd4178d875bba14e3ce74d299c5bf1b129a1",
    "checkov": "docker.io/bridgecrew/checkov@sha256:79e06cc1207eb75566f422ba3cd9eeef8f53dc45cafc1b3f7d1876a976237be6",
    "syft": "ghcr.io/anchore/syft@sha256:f0368b2eb2177250966df45efbd34aa6e9809539ebd391e99eb3bed448564ebb",
    "grype": "ghcr.io/anchore/grype@sha256:050af5654b74bf998e89cb3111c471cee8b71da26af7aafe3458180b4772a843",
    "semgrep": "docker.io/semgrep/semgrep@sha256:b68f9b68483955b85042dac7b4533757779625a02dcf91e470da4c2df1b430be",
    "gitleaks": "ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f",
}
ROOT = Path(__file__).resolve().parents[2]


def prepare(destination):
    from services.runner.runtime import preflight

    architecture = {"aarch64": "arm64", "x86_64": "amd64"}.get(platform.machine())
    if not architecture:
        raise ValueError("Starter runner supports Linux amd64/arm64")
    profiles = {}
    for scanner, image in IMAGES.items():
        print(f"Preparing scanner: {scanner}", flush=True)
        if subprocess.run(["podman", "image", "exists", image]).returncode:
            subprocess.run(["podman", "pull", image], check=True, timeout=900)
        rules = (
            ROOT
            / "scanners/adapters"
            / scanner
            / (
                "config.yaml"
                if scanner in {"syft", "grype", "trivy", "osv", "checkov"}
                else "rules.yaml"
                if scanner == "semgrep"
                else "gitleaks.toml"
            )
        )
        profile = {
            "image": image,
            "platform": "linux/" + architecture,
            "license_reviewed": True,
            "rules_sha256": hashlib.sha256(rules.read_bytes()).hexdigest(),
        }
        preflight(profile)
        if scanner in {"syft", "grype"}:
            subprocess.run(
                [
                    "podman",
                    "run",
                    "--rm",
                    "--pull=never",
                    "--network=none",
                    "--read-only",
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges",
                    "--user=1000:1000",
                    "--timeout=30",
                    "--memory=128m",
                    "--pids-limit=32",
                    "--entrypoint=/busybox/sh",
                    image,
                    "-c",
                    "test -x /busybox/mv && test -x /busybox/sleep",
                ],
                check=True,
            )
        result = subprocess.run(
            [
                "podman",
                "run",
                "--rm",
                "--pull=never",
                "--timeout=60",
                "--network=none",
                "--http-proxy=false",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--user=1000:1000",
                "--memory=512m",
                "--pids-limit=64",
                "--cpus=1",
                "--tmpfs=/tmp:rw,size=64m,mode=1777",
                "--env=HOME=/tmp",
                "--env=SEMGREP_ENABLE_VERSION_CHECK=0",
                "--env=SEMGREP_SEND_METRICS=off",
                "--workdir=/tmp",
                "--entrypoint="
                + (
                    "/osv-scanner"
                    if scanner == "osv"
                    else ("/" if scanner in {"syft", "grype"} else "") + scanner
                ),
                image,
                *(
                    ["version", "-o", "json"]
                    if scanner in {"syft", "grype"}
                    else ["--version" if scanner != "gitleaks" else "version"]
                ),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        version = (
            json.loads(result.stdout)["version"]
            if scanner in {"syft", "grype"}
            else result.stdout.strip()
            .splitlines()[0]
            .removeprefix("osv-scanner version: ")
            .removeprefix("Version: ")
        ).removeprefix("v")
        if not re.fullmatch(r"\d+\.\d+\.\d+", version):
            raise ValueError("Unexpected scanner version output")
        profile["scanner_version"] = version
        profiles[scanner] = profile
    from infra.production.starter_databases import prepare_osv, prepare_trivy

    print("Preparing vulnerability database: Grype", flush=True)
    prepare_database(profiles["grype"], Path(destination).parent)
    print("Preparing vulnerability database: Trivy", flush=True)
    prepare_trivy(profiles["trivy"], Path(destination).parent)
    print("Preparing vulnerability databases: OSV ecosystems", flush=True)
    prepare_osv(profiles["osv"], Path(destination).parent)
    from infra.production.starter_codeql import prepare as prepare_codeql

    print("Preparing CodeQL bundle and language toolchains", flush=True)
    profiles["codeql"] = prepare_codeql(Path(destination).parent)
    destination = Path(destination)
    from infra.production.starter_dast import prepare as prepare_dast

    print("Preparing DAST scanners: ZAP, Nuclei, Nikto", flush=True)
    dast = prepare_dast(destination.parent)
    (destination.parent / "dast-profiles.json").write_text(json.dumps(dast, indent=2))
    (destination.parent / "dast-profiles.json").chmod(0o600)
    destination.write_text(
        json.dumps(
            {
                **profiles["semgrep"],
                "additional_scanners": {s: p for s, p in profiles.items() if s != "semgrep"},
            },
            indent=2,
        )
        + "\n"
    )
    destination.chmod(0o600)
    print("All eight static scanner profiles passed executor runtime preflight")


def prepare_database(profile, directory):
    base = [
        "podman",
        "run",
        "--rm",
        "--http-proxy=false",
        "--read-only",
        "--user=1000:1000",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--memory=1024m",
        "--pids-limit=128",
        "--cpus=1",
        "--timeout=600",
        "--tmpfs=/tmp:rw,size=256m,mode=1777",
        "--env=GRYPE_CHECK_FOR_APP_UPDATE=false",
        "--env=GRYPE_DB_CACHE_DIR=/db",
    ]

    def inspect(cache):
        status = json.loads(
            subprocess.check_output(
                [
                    *base,
                    "--network=none",
                    "--volume",
                    str(cache) + ":/db:ro,Z",
                    profile["image"],
                    "db",
                    "status",
                    "-o",
                    "json",
                ],
                stderr=subprocess.DEVNULL,
            )
        )
        if not status.get("valid") or not re.fullmatch(
            r"v6\.\d+\.\d+", str(status.get("schemaVersion"))
        ):
            raise ValueError("Invalid Grype database or unsupported schema")
        built = datetime.fromisoformat(status["built"].replace("Z", "+00:00"))
        if not 0 <= (datetime.now(timezone.utc) - built).total_seconds() < 86400:
            raise ValueError("Grype database is not fresh enough for installation")
        return status

    # Immutable, hash-checked snapshots can be reused within one day. Never mutate
    # a snapshot referenced by historical runs or disable the server freshness gate.
    cache = None
    for existing in sorted(
        directory.glob("grype-db-*"), key=lambda p: p.stat().st_mtime, reverse=True
    )[:5]:
        if not (existing / "6/vulnerability.db").is_file():
            continue
        try:
            status = inspect(existing)
            cache = existing
            break
        except (ValueError, OSError, subprocess.CalledProcessError):
            continue
    if cache is None:
        cache = directory / ("grype-db-" + uuid.uuid4().hex)
        cache.mkdir(mode=0o777)
        cache.chmod(0o777)
        from infra.production.install_network import download_args

        # Only the database updater needs outbound access. Scanner jobs remain offline.
        network = (
            download_args(grype=True) if os.environ.get("ASOC_CONTAINER_ENGINE") == "docker" else []
        )
        subprocess.run(
            [
                *base,
                *network,
                "--volume",
                str(cache) + ":/db:rw,Z",
                profile["image"],
                "db",
                "update",
            ],
            check=True,
        )
        subprocess.run(["podman", "unshare", "chmod", "-R", "a+rX", str(cache)], check=True)
        status = inspect(cache)
    with (cache / "6/vulnerability.db").open("rb") as database:
        digest = hashlib.file_digest(database, "sha256").hexdigest()
    profile.update(
        database_sha256=digest,
        database_built_at=status["built"],
        database_schema=status["schemaVersion"],
        database_source=status["from"],
        database_path=str(cache),
    )


def install(state, source):
    """Called by the trusted installer, before any API process starts."""
    from infra.production.configure import private

    bundle = json.loads(Path(source).read_text())
    profiles = {
        "semgrep": {k: v for k, v in bundle.items() if k != "additional_scanners"},
        **{s: bundle["additional_scanners"][s] for s in IMAGES if s != "semgrep"},
    }
    runtime_path = state / "runtime/runtime.json"
    runtime = json.loads(runtime_path.read_text())
    for scanner, profile in profiles.items():
        if profile["image"] != IMAGES[scanner]:
            raise ValueError("Starter image differs from pinned release")
        key = (
            "APPSEC_SCANNER_PROFILE"
            if scanner == "semgrep"
            else "APPSEC_" + scanner.upper() + "_PROFILE"
        )
        target = "/runtime/starter-" + scanner + ".json"
        if runtime.get(key) and runtime[key] != target:
            raise ValueError(
                "Existing scanner profile is operator-managed; use --control-plane-only"
            )
        runtime[key] = target
    from services.codeql.distribution import BUNDLES
    from services.codeql.runtime import IMAGE as CODEQL_IMAGE

    codeql = bundle["additional_scanners"]["codeql"]
    architecture = codeql["platform"].split("/")[-1]
    if (
        codeql["rules_sha256"] != BUNDLES[architecture][1]
        or codeql["image"] != CODEQL_IMAGE
        or codeql["scanner_version"] != "2.27.5"
    ):
        raise ValueError("Unknown CodeQL bundle")
    for scanner, profile in profiles.items():
        private(state / "runtime" / ("starter-" + scanner + ".json"), profile)
    runtime["APPSEC_TRIVY_PROJECT_IDS"] = "*"
    runtime["APPSEC_SOURCE_CHECK_PROJECT_IDS"] = "*"
    runtime["APPSEC_CODEQL_ARCHITECTURE"] = architecture
    runtime["APPSEC_CODEQL_CI_PROJECTS"] = "*"
    runtime["APPSEC_SONAR_CONFIG"] = "/integrations/sonar.json"
    private(runtime_path, runtime)


if __name__ == "__main__":
    if os.environ.get("ASOC_CONTAINER_ENGINE") == "docker":
        from infra.production.install_network import download_environment

        download_environment()
    prepare(sys.argv[1])
