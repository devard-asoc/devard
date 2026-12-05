"""Materialize only the build's curated source tree in a daemon-owned volume."""

import json
import os
import shutil
import sys
from pathlib import Path


def stage(source, destination, release=""):
    source, destination = Path(source), Path(destination)
    marker = destination / ".devard-source-ready"
    if marker.exists():
        if marker.read_text() != release:
            raise ValueError("Source volume belongs to a different release")
        return
    for item in source.iterdir():
        target = destination / item.name
        if item.is_dir():
            shutil.copytree(item, target, dirs_exist_ok=True)
        else:
            shutil.copyfile(item, target)
    if release:
        document = json.loads(release)
        if not isinstance(document.get("id"), str) or not document["id"]:
            raise ValueError("Invalid RELEASE.json")
        (destination / "RELEASE.json").write_text(json.dumps(document))
    marker.write_text(release)


if __name__ == "__main__":
    stage("/opt/devard-source", sys.argv[1], os.environ.get("DEVARD_RELEASE_JSON", ""))
