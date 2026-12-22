"""Cross-check OSV's --all-packages inventory without uploading dependency lists."""

import re
from collections import defaultdict

from ..source_checks import pins
from ..source_full import engine_path, npm_versions
from ..syft.versions import version_status


def _matches(source, observed, resolution):
    if source.name == "requirements.txt":
        actual = {(re.sub("[-_.]+", "-", name).lower(), v) for name, v in observed}
        return actual == pins(source.read_bytes()).keys()
    if source.name == "package-lock.json":
        required = npm_versions(source.read_bytes(), dependencies_only=True)
        # The project itself and local workspaces can also be reported.
        return required <= observed
    if resolution:
        actual = {(name, v.removeprefix("v")) for name, v in observed}
        expected = {("stdlib", resolution["go_version"])}
        expected.update((m["name"], m["version"].removeprefix("v")) for m in resolution["modules"])
        return expected <= actual
    return True


def verified_paths(output, checked, empty_paths, selected, go_resolution):
    """Never certify a file from one package when others were silently skipped."""
    complete = set(checked) | empty_paths
    packages = defaultdict(set)
    for result in output.get("results") or []:
        path = engine_path(result["source"]["path"], "osv")
        for entry in result["packages"]:
            package = entry["package"]
            name, version = package.get("name"), package.get("version")
            if (
                path in empty_paths
                or not isinstance(name, str)
                or not name.strip()
                or not isinstance(version, str)
                or version_status(version) != "reported"
            ):
                complete.discard(path)
            else:
                packages[path].add((name, version))
    if selected is None:
        return sorted(complete)
    # Only read files enumerated from the runner's controlled staging directory.
    # Never open paths supplied by a scanner or its diagnostic logs.
    files = {
        file.relative_to(selected).as_posix(): file
        for file in selected.rglob("*")
        if file.is_file() and not file.is_symlink()
    }
    if not complete <= files.keys():
        raise ValueError("unexpected_osv_input")
    return sorted(
        path for path in complete if _matches(files[path], packages[path], go_resolution.get(path))
    )
