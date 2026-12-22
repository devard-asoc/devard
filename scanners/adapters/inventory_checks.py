"""Shared rules for the completeness of a package inventory, separate from findings."""

import re
from urllib.parse import unquote

from .syft.versions import version_status


def _comparable_version(package, value):
    """Normalize only equivalent spellings in ecosystems that define them."""
    if package.startswith("pkg:golang/") and re.fullmatch(
        r"v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?", value
    ):
        return value[1:]
    if package.startswith(("pkg:maven/", "pkg:nuget/")) and re.fullmatch(
        r"\[[0-9A-Za-z][0-9A-Za-z._+-]*\]", value
    ):
        return value[1:-1]
    return value


def component_warning(version, purl):
    """Require matching version evidence from the SBOM field and the package URL."""
    if not purl or version_status(version) != "reported":
        return "unresolved_components"
    # Separate qualifiers and subpaths before decoding. A literal '+' in a
    # release identifier is not the space used in URL form parameters.
    path = purl.partition("#")[0].partition("?")[0]
    package, _, encoded = path.rpartition("@")
    decoded = unquote(encoded, errors="strict")
    if (
        not re.fullmatch(r"pkg:[a-zA-Z][a-zA-Z0-9.+-]*/[^\s]+", package)
        or package.endswith("/")
        or _comparable_version(package, decoded) != _comparable_version(package, version)
    ):
        return "inconsistent_package_version"
    return None


def component_index(components):
    """Each scanner reference must identify exactly one accepted component."""
    if not isinstance(components, list) or len(components) > 100000:
        raise ValueError("invalid_inventory")
    index = {}
    for component in components:
        ref = component["ref"]
        if not isinstance(ref, str) or not ref.strip() or ref in index:
            raise ValueError("invalid_component_ref")
        index[ref] = component
    return index


def coverage(index, *, incomplete):
    if not index:
        return "unsupported"
    if incomplete or any(component_warning(c["version"], c["purl"]) for c in index.values()):
        return "partial"
    return "complete"


def canonical_advisory(identifier, related):
    """Only a well-formed CVE is a canonical cross-scanner alias."""
    aliases = {identifier, *related}
    if any(not isinstance(a, str) or not a.strip() or len(a) > 200 for a in aliases):
        raise ValueError("invalid_advisory_id")
    aliases = sorted(aliases)
    canonical = next((a for a in aliases if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", a)), identifier)
    return canonical, aliases
