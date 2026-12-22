"""Resolve an operator-published database without changing the scanner allowlist."""

import hashlib
import os
import re
from pathlib import Path

from infra.ops.common import private_json

FIELDS = {
    "database_built_at",
    "database_path",
    "database_schema",
    "database_sha256",
    "database_source",
    "database_verification",
    "database_layer_sha256",
}
PINS = ("database_sha256", "database_built_at", "database_schema")


def verify_snapshots(profile_file, digests):
    """Read immutable public database files as the actual worker UID. No jobs."""
    from scanners.adapters import source_runtime
    from scanners.adapters.trivy import runtime as trivy

    profiles = private_json(profile_file)["additional_scanners"]
    for name, expected in zip(("grype", "trivy", "osv"), digests, strict=True):
        profile = profiles[name]
        if profile["database_sha256"] != expected:
            raise ValueError("Published database profile differs")
        path = Path(profile["database_path"])
        if name == "trivy":
            trivy.database(profile, path)
        elif name == "osv":
            source_runtime.database({"profile": profile, "database_path": path})
        else:
            with (path / "6/vulnerability.db").open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
                    raise ValueError("Grype database mismatch")


def same_tool(left, right):
    return {k: v for k, v in left.items() if k not in FIELDS} == {
        k: v for k, v in right.items() if k not in FIELDS
    }


def database_path(profile_file, scanner, allowed, requested):
    """Use local paths only. A job can supply pins but never a mount path."""
    if all(allowed[k] == requested[k] for k in PINS):
        return allowed["database_path"]
    if os.environ.get("ASOC_CONTAINER_ENGINE") != "docker":
        raise ValueError("Database differs from runner allowlist")
    # The installer replaces this private file only after all three downloads pass.
    current = private_json(profile_file)["additional_scanners"][scanner]
    if not same_tool(allowed, current) or any(current[k] != requested[k] for k in PINS):
        raise ValueError("Unapproved database rotation")
    path = Path(current["database_path"])
    if (
        path.parent.parent != profile_file.resolve().parent
        or not re.fullmatch(r"feeds-[0-9a-f]{32}", path.parent.name)
        or not re.fullmatch(scanner + r"-db-(?:[0-9a-f]{32}|[0-9a-f]{64})", path.name)
        or not path.is_dir()
        or path.resolve(strict=True) != path
    ):
        raise ValueError("Unexpected database directory")
    return str(path)
