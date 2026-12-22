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
    # A tilde inside a Debian version can be part of an exact prerelease.
    if version.startswith("~") or re.fullmatch(r"(?:[0-9]+\.)+[xX]", version):
        return "range"
    if re.search(r"[<>=^*|]", version) or (
        version.startswith(("[", "(")) and "," in version and version.endswith(("]", ")"))
    ):
        return "range"
    return "reported"
