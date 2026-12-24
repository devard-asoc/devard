"""Read existing immutable scanner evidence without remote lookups or package installation."""

import hashlib
import json
from collections import deque
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit

from django.db.models import Q

from .dependency_graphs import LOCKFILES, resolved_chain
from .execution import sources_for
from .storage import MAX_REPORT, read_bytes


def occurrence_history(history, project_id, evidence_run_id):
    """Keep the card and the evidence panel on the same bounded, ordered page."""
    ordering = ["-created_at", "-observation_id"]
    if evidence_run_id:
        # Choose the requested evidence before the history limit and per-scanner
        # deduplication. The card, triage and original discovery remain project-wide.
        history = history.annotate(
            preferred=Q(
                observation__attempt__job__run_id=evidence_run_id,
                observation__attempt__job__run__project_id=project_id,
            )
        )
        ordering.insert(0, "-preferred")
    return history.order_by(*ordering)[:100]


def artifact_json(artifact):
    try:
        raw = read_bytes(artifact.object_key, MAX_REPORT)
        if hashlib.sha256(raw).hexdigest() != artifact.sha256:
            return {}
        document = json.loads(raw)
        return document if isinstance(document, dict) else {}
    except (OSError, ValueError, UnicodeError):
        return {}


def codeflows(report, result_index, manifest):
    """Only locations that belong to the analyzed snapshot cross the API boundary."""
    allowed = {row["path"] for row in manifest}
    results = [result for run in report.get("runs", []) for result in run.get("results", [])]
    if not 0 <= result_index < len(results):
        return []
    flows = []
    for flow in results[result_index].get("codeFlows", [])[:8]:
        for thread in flow.get("threadFlows", [])[:4]:
            steps = []
            for item in thread.get("locations", [])[:60]:
                location = item.get("location", {})
                physical = location.get("physicalLocation", {})
                uri = urlsplit(physical.get("artifactLocation", {}).get("uri", ""))
                path = unquote(uri.path).removeprefix("/tmp/source/").removeprefix("/input/")
                line = physical.get("region", {}).get("startLine")
                if (
                    uri.scheme not in {"", "file"}
                    or uri.netloc
                    or path not in allowed
                    or type(line) is not int
                    or line < 1
                ):
                    continue
                steps.append(
                    {"path": path, "line": line, "role": "source" if not steps else "intermediate"}
                )
            if len(steps) >= 2:
                steps[-1]["role"] = "sink"
                flows.append({"origin": "scanner", "steps": steps})
    return flows[:8]


def semgrep_flows(report, result_index, manifest):
    """Semgrep OSS generally omits traces; preserve a trace only when actually present."""
    results = report.get("results", [])
    if not 0 <= result_index < len(results):
        return []
    trace = results[result_index].get("extra", {}).get("dataflow_trace") or {}
    allowed = {row["path"] for row in manifest}
    steps = []
    for field, role in [
        ("taint_source", "source"),
        ("intermediate_vars", "intermediate"),
        ("taint_sink", "sink"),
    ]:
        value = trace.get(field)
        if field == "intermediate_vars":
            values = value if isinstance(value, list) else []
        else:
            values = [value]
        for entry in values[:60]:
            # Semgrep represents source/sink as ["CliLoc", [location, text]].
            if isinstance(entry, list) and len(entry) == 2 and entry[0] == "CliLoc":
                entry = entry[1][0] if entry[1] else {}
            if not isinstance(entry, dict):
                continue
            location = entry.get("location", entry)
            path = str(location.get("path", "")).removeprefix("/input/").removeprefix("./")
            line = location.get("start", {}).get("line")
            if path in allowed and type(line) is int and line > 0:
                steps.append({"path": path, "line": line, "role": role})
    return [{"origin": "scanner", "steps": steps}] if len(steps) > 1 else []


def npm_chain(document, package_name, version):
    """Follow actual npm v2/v3 installation paths and Node's ancestor lookup."""
    packages = document.get("packages", {})
    if not isinstance(packages, dict) or len(packages) > 50000:
        return None
    targets = {
        path
        for path, value in packages.items()
        if isinstance(value, dict)
        and value.get("version") == version
        and (value.get("name") or path.rsplit("node_modules/", 1)[-1]) == package_name
    }
    roots = [path for path in packages if "node_modules" not in PurePosixPath(path).parts]
    queue = deque((root, [document.get("name") or root or "project"]) for root in roots)
    seen = set()
    while queue and len(seen) < 50000:
        path, chain = queue.popleft()
        if path in seen:
            continue
        seen.add(path)
        entry = packages.get(path, {})
        dependencies = {
            **entry.get("dependencies", {}),
            **entry.get("devDependencies", {}),
            **entry.get("optionalDependencies", {}),
        }
        for name in dependencies:
            parent = path
            while True:
                candidate = (parent + "/" if parent else "") + "node_modules/" + name
                if candidate in packages:
                    break
                if not parent:
                    candidate = None
                    break
                parent = parent.rsplit("/", 1)[0] if "/" in parent else ""
            if candidate is None:
                continue
            node = packages[candidate]
            child_chain = chain + [name + "@" + str(node.get("version", "?"))]
            if candidate in targets:
                return {
                    "kind": "direct" if len(child_chain) == 2 else "transitive",
                    "chain": child_chain,
                    "dev_dependency": name in entry.get("devDependencies", {}),
                }
            if len(child_chain) < 60:
                queue.append((candidate, child_chain))
    return None


def dependency(snapshot, location):
    """Return only a chain that can be verified from a committed manifest/lockfile."""
    name, version = location.get("package_name"), location.get("package_version")
    result = {
        "kind": "unknown",
        "chain": [],
        "manifest": None,
        "dev_dependency": None,
        "fixed_versions": location.get("fixed_versions", []),
        "upgrade_scope": "unknown",
    }
    if not name or not version:
        return result
    candidates = [
        row["path"]
        for row in snapshot.manifest
        if PurePosixPath(row["path"]).name in {"package-lock.json", "requirements.txt"} | LOCKFILES
    ]
    try:
        sources = sources_for(snapshot, candidates.__contains__)
        from .models import DependencyResolution
        resolution = DependencyResolution.objects.filter(run__snapshot=snapshot).order_by('-created_at').first()
        if resolution:
            sources.update({path: raw.encode() for path, raw in resolution.documents.items()})
    except (OSError, ValueError):
        return result
    for path, content in sorted(sources.items(), key=lambda item: item[0] != location.get("path")):
        if PurePosixPath(path).name in LOCKFILES:
            try:
                match = resolved_chain(sources, path, name, version)
            except (ValueError, TypeError, KeyError, AttributeError, UnicodeError, IndexError):
                continue
            if match:
                result.update(match)
                break
            continue
        if path.endswith("package-lock.json"):
            try:
                match = npm_chain(json.loads(content), name, version)
            except (ValueError, TypeError, AttributeError):
                continue
            if match:
                result.update(match, manifest=path)
                break
        else:
            import re

            normalized = re.sub(r"[-_.]+", "-", name).lower()
            for line in content.decode("utf-8", "replace").splitlines():
                match = re.fullmatch(r"\s*([\w.-]+)\s*==\s*([^\s;#]+)\s*(?:#.*)?", line)
                if (
                    match
                    and re.sub(r"[-_.]+", "-", match[1]).lower() == normalized
                    and match[2] == version
                ):
                    result.update(manifest=path, chain=[path, name + "@" + version])
                    # A requirements export can include transitive pins, so directness stays unknown.
                    break
    import re

    current = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", version)
    fixed = [
        re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", item)
        for item in result["fixed_versions"]
        if isinstance(item, str)
    ]
    fixed = [
        item
        for item in fixed
        if item
        and (not current or tuple(map(int, item.groups())) > tuple(map(int, current.groups())))
    ]
    if current and fixed:
        result["upgrade_scope"] = (
            "same_major_available"
            if any(item[1] == current[1] for item in fixed)
            else "major_change"
        )
    return result


def sbom_chain(run, location):
    from .models import SBOM

    sbom = SBOM.objects.select_related("artifact").filter(job__run=run).first()
    if sbom is None:
        return None
    document = artifact_json(sbom.artifact)
    graph = {
        node.get("ref"): node.get("dependsOn", [])
        for node in document.get("dependencies", [])
        if isinstance(node, dict)
    }
    root = document.get("metadata", {}).get("component", {}).get("bom-ref")
    components = {
        item.get("bom-ref"): item
        for item in document.get("components", [])
        if isinstance(item, dict)
    }
    target = location.get("component_ref")
    if not root or target not in components or root not in graph:
        return None
    queue, seen = deque([(root, [root])]), set()
    while queue and len(seen) < 50000:
        node, chain = queue.popleft()
        if node in seen:
            continue
        seen.add(node)
        if node == target:
            return {
                "kind": "direct" if len(chain) == 2 else "transitive",
                "chain": [
                    components.get(ref, {}).get("name", ref)
                    + (
                        "@" + components[ref]["version"]
                        if components.get(ref, {}).get("version")
                        else ""
                    )
                    for ref in chain
                ],
                "manifest": None,
                "dev_dependency": None,
                "evidence": "CycloneDX dependencies",
            }
        if len(chain) < 60:
            queue.extend(
                (child, chain + [child]) for child in graph.get(node, []) if isinstance(child, str)
            )
    return None
