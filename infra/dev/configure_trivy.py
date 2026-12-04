"""Prepare the verified offline Trivy SBOM profile without activating it by default.

No source code is executed. Official OCI database blobs are SHA256-verified,
extracted by allowlist, age-checked and copied read-only to the Linux VM. Activation
requires the reviewed server/runner wiring and a separate enrolled Trivy worker.
"""

import argparse
import hashlib
import json
import os
import subprocess
import tarfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[2]
IMAGE = "docker.io/aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
VERSION = "0.76.2"
REVISION = "3f6334d223b52188324af3b9923b4249cd206652"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--activate", action="store_true")
    args = parser.parse_args()
    repo = "aquasecurity/trivy-db"
    cache = ROOT / ".local/trivy-db"
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    token = requests.get(
        "https://ghcr.io/token",
        params={"service": "ghcr.io", "scope": "repository:" + repo + ":pull"},
        timeout=20,
    ).json()["token"]
    headers = {
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.oci.image.manifest.v1+json",
    }
    response = requests.get(
        "https://ghcr.io/v2/" + repo + "/manifests/2", headers=headers, timeout=30
    )
    response.raise_for_status()
    manifest = response.json()
    manifest_hash = hashlib.sha256(response.content).hexdigest()
    if len(manifest.get("layers", [])) != 1:
        raise SystemExit("Unexpected database OCI layout")
    layer = manifest["layers"][0]
    if (
        layer["size"] > 1024**3
        or layer["mediaType"] != "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip"
    ):
        raise SystemExit("Unexpected database OCI layer")
    archive = cache / "database.tar.gz"
    if (
        not archive.exists()
        or archive.stat().st_size != layer["size"]
        or hashlib.file_digest(archive.open("rb"), "sha256").hexdigest()
        != layer["digest"].split(":")[1]
    ):
        temporary = archive.with_suffix(".part")
        identity = temporary.with_suffix(".digest")
        if not identity.exists() or identity.read_text() != layer["digest"]:
            temporary.unlink(missing_ok=True)
            identity.write_text(layer["digest"])
        for attempt in range(30):
            offset = temporary.stat().st_size if temporary.exists() else 0
            if offset == layer["size"]:
                break
            try:
                with requests.get(
                    "https://ghcr.io/v2/" + repo + "/blobs/" + layer["digest"],
                    headers={**headers, **({"Range": f"bytes={offset}-"} if offset else {})},
                    stream=True,
                    timeout=(15, 60),
                ) as download:
                    download.raise_for_status()
                    append = offset > 0 and download.status_code == 206
                    if append and not download.headers.get("Content-Range", "").startswith(
                        f"bytes {offset}-"
                    ):
                        raise SystemExit("Invalid resumed database range")
                    with temporary.open("ab" if append else "wb") as out:
                        for chunk in download.iter_content(256 * 1024):
                            out.write(chunk)
                            if out.tell() > layer["size"]:
                                raise SystemExit("Database size mismatch")
            except requests.RequestException:
                if attempt == 29:
                    raise
                time.sleep(1)
        if (
            temporary.stat().st_size != layer["size"]
            or hashlib.file_digest(temporary.open("rb"), "sha256").hexdigest()
            != layer["digest"].split(":")[1]
        ):
            raise SystemExit("Database hash mismatch")
        temporary.replace(archive)
    db = cache / "cache/db"
    db.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive) as tar:
        members = tar.getmembers()
        if (
            len(members) != 2
            or {m.name for m in members} != {"trivy.db", "metadata.json"}
            or any(not m.isfile() or m.size > 2 * 1024**3 for m in members)
        ):
            raise SystemExit("Unsafe database archive")
        for member in members:
            with tar.extractfile(member) as source, (db / member.name).open("wb") as out:
                import shutil

                shutil.copyfileobj(source, out)
    metadata = json.loads((db / "metadata.json").read_text())
    built = datetime.fromisoformat(metadata["UpdatedAt"].replace("Z", "+00:00"))
    if (
        metadata["Version"] != 2
        or built.tzinfo is None
        or not timedelta(minutes=-5) <= datetime.now(timezone.utc) - built <= timedelta(hours=72)
    ):
        raise SystemExit("Database schema or freshness invalid")
    metadata["DownloadedAt"] = datetime.now(timezone.utc).isoformat()
    (db / "metadata.json").write_text(json.dumps(metadata))
    digest = hashlib.file_digest((db / "trivy.db").open("rb"), "sha256").hexdigest()
    env = {**os.environ, "LIMA_HOME": str(ROOT / ".local/lima")}
    lima = str(ROOT / ".local/vm-tools/bin/limactl")
    base = [lima, "shell", "--workdir=/workspace", "appsec", "--"]
    image = json.loads(
        subprocess.check_output(base + ["podman", "image", "inspect", IMAGE], env=env)
    )[0]
    if (
        image["Os"] != "linux"
        or image["Architecture"] != "arm64"
        or image.get("Labels", {}).get("org.opencontainers.image.version") != VERSION
        or image.get("Labels", {}).get("org.opencontainers.image.revision") != REVISION
    ):
        raise SystemExit("Actual Trivy image provenance changed")
    license_path = ROOT / "scanners/adapters/trivy/LICENSE"
    license_text = requests.get(
        "https://raw.githubusercontent.com/aquasecurity/trivy/" + REVISION + "/LICENSE", timeout=20
    )
    license_text.raise_for_status()
    if (
        b"Apache License" not in license_text.content
        or license_text.content != license_path.read_bytes()
    ):
        raise SystemExit("Pinned license text mismatch")
    home = subprocess.check_output(base + ["sh", "-c", 'printf %s "$HOME"'], env=env, text=True)
    destination = home + "/.config/appsec/trivy-db-" + digest[:16]
    subprocess.run(base + ["mkdir", "-p", destination + "/db"], env=env, check=True)
    for name in ["trivy.db", "metadata.json"]:
        subprocess.run(
            [lima, "copy", str(db / name), "appsec:" + destination + "/db/" + name],
            env=env,
            check=True,
            stdout=subprocess.DEVNULL,
        )
    subprocess.run(base + ["chmod", "-R", "a+rX", destination], env=env, check=True)
    profile = {
        "image": IMAGE,
        "platform": "linux/arm64",
        "scanner_version": VERSION,
        "license_reviewed": True,
        "license": "Apache-2.0",
        "license_sha256": hashlib.sha256(license_text.content).hexdigest(),
        "rules_sha256": hashlib.sha256(
            (ROOT / "scanners/adapters/trivy/config.yaml").read_bytes()
        ).hexdigest(),
        "database_sha256": digest,
        "database_built_at": metadata["UpdatedAt"],
        "database_schema": "2",
        "database_source": "ghcr.io/" + repo + "@sha256:" + manifest_hash,
        "database_layer_sha256": layer["digest"].split(":")[1],
        "database_path": destination,
    }
    path = ROOT / ".local/trivy-profile.json"
    path.write_text(json.dumps(profile, indent=2))
    path.chmod(0o600)
    if args.activate:
        import sys
        import uuid

        config_path = ROOT / ".local/dev-env.json"
        original_config = json.loads(config_path.read_text())
        active_projects = {
            v.strip()
            for v in original_config.get("APPSEC_TRIVY_PROJECT_IDS", "").split(",")
            if v.strip()
        }
        project = json.loads((ROOT / ".local/gitlab-selfhosted/state.json").read_text())[
            "project_id"
        ]
        active_projects.add(str(uuid.UUID(project)))
        old_path = original_config.get("APPSEC_TRIVY_PROFILE")
        old_profile = (
            json.loads(Path(old_path).read_text()) if old_path and Path(old_path).exists() else None
        )
        identity_fields = (
            "image",
            "platform",
            "scanner_version",
            "license_reviewed",
            "rules_sha256",
            "database_sha256",
            "database_built_at",
            "database_schema",
            "database_source",
        )

        def fingerprint(value):
            return (
                hashlib.sha256(
                    json.dumps({k: value[k] for k in identity_fields}, sort_keys=True).encode()
                ).hexdigest()
                if value
                else None
            )

        new_hash = fingerprint(profile)
        changed = new_hash != fingerprint(old_profile)
        immutable = ROOT / ".local/trivy-profiles" / (new_hash + ".json")
        immutable.parent.mkdir(mode=0o700, exist_ok=True)
        if immutable.exists() and json.loads(immutable.read_text()) != profile:
            raise SystemExit("Immutable Trivy profile differs")
        if not immutable.exists():
            immutable.write_text(json.dumps(profile, indent=2))
            immutable.chmod(0o600)
        config = {
            **original_config,
            "APPSEC_TRIVY_PROFILE": str(immutable),
            "APPSEC_TRIVY_PROJECT_IDS": ",".join(sorted(active_projects)),
        }
        os.environ.update(config)
        os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
        sys.path.insert(0, str(ROOT / "apps/api"))
        import django

        django.setup()
        from core.authorization import authorize
        from core.models import AuditEvent, Project
        from django.contrib.auth import get_user_model
        from django.db import transaction

        actor = get_user_model().objects.get(username="owner")
        previous_ids = set(original_config.get("APPSEC_TRIVY_PROJECT_IDS", "").split(","))
        written = False
        try:
            with transaction.atomic():
                projects = list(
                    Project.objects.select_for_update(no_key=True)
                    .filter(id__in=active_projects)
                    .order_by("id")
                )
                if len(projects) != len(active_projects):
                    raise ValueError("Configured project unavailable")
                for p in projects:
                    authorize(actor, p.id, "credential:write")
                    authorize(actor, p.id, "profile:edit")
                    if changed or str(p.id) not in previous_ids:
                        p.security_revision += 1
                        p.save(update_fields=["security_revision"])
                        AuditEvent.objects.create(
                            project=p,
                            actor=actor,
                            action="scanner.trivy.activated." + new_hash,
                            resource_id=p.id,
                        )
                config_path.write_text(json.dumps(config, indent=2))
                config_path.chmod(0o600)
                written = True
        except BaseException:
            if written:
                config_path.write_text(json.dumps(original_config, indent=2))
                config_path.chmod(0o600)
            raise
    print(
        "Prepared verified offline Trivy profile; "
        + (
            "activation configured; restart API only after active runs finish"
            if args.activate
            else "not activated"
        )
    )


if __name__ == "__main__":
    main()
