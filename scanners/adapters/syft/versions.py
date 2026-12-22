"""Describe the version supplied by an inventory without guessing a package release."""

import re


def version_status(value: str | None) -> str:
    version = (value or "").strip()
    if not version:
        return "missing"
    if version.lower() in {"unknown", "unspecified", "latest", "noassertion"}:
        return "placeholder"
    if "${" in version:
        return "variable"
    if re.search(r"[<>=~^*|]", version) or (
        version.startswith(("[", "(")) and "," in version and version.endswith(("]", ")"))
    ):
        return "range"
    return "reported"
