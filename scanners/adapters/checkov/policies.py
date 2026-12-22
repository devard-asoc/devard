"""Bind native Devard graph policies to the existing Checkov configuration digest."""

import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path

import yaml

CONFIG = Path(__file__).with_name("config.yaml")
BUNDLE = Path(__file__).with_name("devard-policies.yaml")


def _read(config):
    raw = BUNDLE.read_bytes()
    mount = "/devard-checks/" + hashlib.sha256(raw).hexdigest()
    if yaml.safe_load(config).get("external-checks-dir") != mount:
        raise ValueError("checkov_policy_bundle_mismatch")
    checks = {}
    for check in yaml.safe_load(raw):
        metadata = check["metadata"]
        rule = metadata["id"]
        if (
            not re.fullmatch(r"CKV2_DEVARD_[1-9][0-9]*", rule)
            or rule in checks
            or metadata["severity"] not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
            or not isinstance(metadata["name"], str)
            or not 1 <= len(metadata["name"]) <= 200
            or not isinstance(check["definition"], dict)
        ):
            raise ValueError("invalid_checkov_policy")
        checks[rule] = check
    if not checks:
        raise ValueError("empty_checkov_policy_bundle")
    return mount, checks


@lru_cache(maxsize=1)
def catalog():
    config = CONFIG.read_bytes()
    _, checks = _read(config)
    return hashlib.sha256(config).hexdigest(), {
        rule: check["metadata"] for rule, check in checks.items()
    }


def stage_policies(workspace):
    """Only the pinned bundle may populate this executable Checkov search path."""
    mount, checks = _read((workspace / "rules.yaml").read_bytes())
    target = workspace / "devard-checks"
    target.mkdir()
    target.chmod(0o755)
    # Never expose the adapter tree or any source-controlled plugins to Checkov.
    # The graph registry accepts a single JSON object per file.
    for rule, check in checks.items():
        path = target / (rule + ".json")
        path.write_text(json.dumps(check))
        path.chmod(0o444)
    return f"{target}:{mount}:ro,Z"
