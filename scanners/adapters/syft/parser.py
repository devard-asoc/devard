"""Bounded CycloneDX inventory from real Syft; no inferred dependency versions."""

import json
from pathlib import PurePosixPath

from jsonschema import ValidationError

from ..inventory_checks import component_warning
from .schema import validate

PARSER_VERSION = "syft-cyclonedx-v1"
LOCKS = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}


def parse(report, manifest, scanner_version):
    try:
        if len(report) > 20 * 1024 * 1024:
            raise ValueError()
        doc = json.loads(report)
        validate(doc)
        tools = doc["metadata"]["tools"]["components"]
        if (
            doc["bomFormat"] != "CycloneDX"
            or doc["specVersion"] != "1.7"
            or not any(
                t.get("name") == "syft" and t.get("version") == scanner_version for t in tools
            )
            or not isinstance(doc.get("components", []), list)
            or len(doc.get("components", [])) > 50000
        ):
            raise ValueError()
        seen, components = set(), []
        for raw in doc.get("components", []):
            if raw.get("type") == "file":
                continue
            ref, name = raw["bom-ref"], raw["name"]
            version, purl = raw.get("version"), raw.get("purl")
            if (
                not isinstance(ref, str)
                or not ref.strip()
                or len(ref) > 512
                or ref in seen
                or not isinstance(name, str)
                or not name.strip()
                or len(name) > 512
                or version is not None
                and (not isinstance(version, str) or len(version) > 512)
                or purl is not None
                and (not isinstance(purl, str) or not purl.startswith("pkg:") or len(purl) > 4096)
            ):
                raise ValueError()
            seen.add(ref)
            licenses = []
            for entry in raw.get("licenses", []):
                value = (
                    entry.get("expression")
                    or entry.get("license", {}).get("id")
                    or entry.get("license", {}).get("name")
                )
                if value:
                    if not isinstance(value, str) or len(value) > 512:
                        raise ValueError()
                    licenses.append(value)
            components.append(
                {
                    "ref": ref,
                    "name": name,
                    "version": version,
                    "purl": purl,
                    "licenses": sorted(set(licenses)),
                }
            )
        paths = [PurePosixPath(item["path"]) for item in manifest]
        warnings = []
        diagnostics = [
            p.get("value")
            for p in doc["metadata"].get("properties", [])
            if p.get("name") == "appsec:runtime:diagnostics-present"
        ]
        if diagnostics != ["false"]:
            warnings.append(
                "scanner_diagnostics"
                if diagnostics == ["true"]
                else "execution_diagnostics_unknown"
            )
        # A workspace lock can cover a child package, but not a sibling project.
        lock_dirs = {path.parent for path in paths if path.name in LOCKS}
        if any(
            path.name == "package.json" and lock_dirs.isdisjoint(path.parents) for path in paths
        ):
            warnings.append("npm_lockfile_missing")
        dotnet_names = {path.name.lower() for path in paths}
        if any(name.endswith((".csproj", ".vbproj")) for name in dotnet_names) and not any(
            name == "packages.lock.json" or name.endswith((".deps.json", ".dll", ".exe", ".bpl"))
            for name in dotnet_names
        ):
            warnings.append("dotnet_inventory_evidence_missing")
        issues = {component_warning(c["version"], c["purl"]) for c in components}
        warnings.extend(sorted(issues - {None}))
        if not components:
            warnings.append("no_components")
        coverage = "unsupported" if not components else ("partial" if warnings else "complete")
        return {
            "spec_version": doc["specVersion"],
            "components": components,
            "warnings": warnings,
            "coverage": coverage,
        }
    except (
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        ValidationError,
        RecursionError,
        OverflowError,
    ):
        raise ValueError("invalid_syft_sbom") from None
