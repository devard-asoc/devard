"""First-party query packs, independent of the pinned upstream CLI bundle."""

import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2] / "scanners/adapters/codeql"
PARSER_VERSION = "codeql-sarif-v3"
# This list is operator code. Neither the job nor its source archive supplies query paths.
PACKS = {
    "python": ("AlternateApproval.ql", "CheckCollection.ql", "DecodedExecution.ql"),
    "javascript": (
        "AsyncArrayComparator.ql",
        "AsyncArrayPredicate.ql",
        "AsyncCallbacks.qll",
        "EvalDecodedLiteral.ql",
        "UninvokedPromiseTasks.ql",
    ),
    "java": (
        "ContradictoryNullStreamMatch.ql",
        "DecodedClass.ql",
        "SplitIndexOutsideLimit.ql",
        "UnmodifiableCollectionWrite.ql",
    ),
}


def _pack(language):
    files, rules = {}, []
    for name in ("qlpack.yml", *PACKS[language]):
        path = ROOT / language / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 128 * 1024:
            raise ValueError("Invalid CodeQL policy file")
        files[name] = path.read_bytes()
        if name.endswith(".ql"):
            (rule,) = re.findall(
                r"(?m)^\s*\* @id ([a-z]+/devard/[a-z0-9-]+)$", files[name].decode()
            )
            if rule in rules:
                raise ValueError("Duplicate CodeQL policy ID")
            rules.append(rule)
    hashes = {name: hashlib.sha256(raw).hexdigest() for name, raw in files.items()}
    digest = hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()
    return files, {"sha256": digest, "rules": sorted(rules)}


def manifest(languages):
    """Snapshot the content and the required rule IDs for each scheduled extractor."""
    return {lang: _pack(lang)[1] for lang in sorted(PACKS.keys() & set(languages))}


def stage(root, languages, profile):
    """Stage only inspected bytes outside the scanned sources. Keep v1/v2 replays intact."""
    if profile.get("parser_version") in {"codeql-sarif-v1", "codeql-sarif-v2"}:
        return {}
    packs = {lang: _pack(lang) for lang in sorted(PACKS.keys() & set(languages))}
    expected = {lang: descriptor for lang, (_, descriptor) in packs.items()}
    # Personal scans have no persisted CI profile. They use this worker's shipped packs.
    if (
        profile.get("parser_version") == PARSER_VERSION
        and profile.get("devard_queries") != expected
    ):
        raise ValueError("CodeQL policy differs from the scheduled profile")
    for language, (files, _) in packs.items():
        directory = root / language
        directory.mkdir(parents=True)
        directory.chmod(0o755)
        for name, raw in files.items():
            (directory / name).write_bytes(raw)
            (directory / name).chmod(0o444)
    if packs:
        root.chmod(0o755)
    return expected


def environment(expected):
    """Trusted language/digest pairs only, never a path or switches supplied by the job."""
    values = " ".join(f"{language}={pack['sha256']}" for language, pack in expected.items())
    return "DEVARD_POLICIES=" + values


def verify(runs, expected):
    """Even a clean run must have executed the requested queries and recorded the digest."""
    observed = set()
    for run in runs:
        language = run["automationDetails"]["id"].removesuffix("/")
        tool = run["tool"]
        declared = [
            rule["id"]
            for part in [tool["driver"], *tool.get("extensions", [])]
            for rule in part.get("rules", [])
            if "/devard/" in rule["id"]
        ]
        digest = run.get("properties", {}).get("devardPolicySha256")
        descriptor = expected.get(language, {})
        if (
            digest != descriptor.get("sha256")
            or sorted(declared) != descriptor.get("rules", [])
            or any(
                "/devard/" in row["ruleId"] and row["ruleId"] not in declared
                for row in run["results"]
            )
        ):
            raise ValueError("Incorrect or missing CodeQL policy evidence")
        observed.add(language)
    if not expected.keys() <= observed:
        raise ValueError("Missing CodeQL policy language")
