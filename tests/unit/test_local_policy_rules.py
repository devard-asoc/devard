"""Exercise the bundled policies against synthetic inputs, never the working tree."""

import hashlib
import json
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml

from scanners.adapters.checkov import policies
from scanners.adapters.gitleaks import parser as gitleaks
from scanners.adapters.source_checks import parse_report
from scanners.adapters.source_full import PROFILE_IDS, builtin_checks
from scanners.adapters.source_runtime import argv, collect

FIXTURES = Path(__file__).resolve().parents[1] / "scanners/checkov"
CONFIG = policies.CONFIG.read_bytes()
PROFILE = {
    "id": PROFILE_IDS["checkov"],
    "image": "fixture",
    "scanner_version": "3.2.531",
    "rules_sha256": hashlib.sha256(CONFIG).hexdigest(),
}
JOB = {"scanner": "checkov", "profile": PROFILE}
KEY_RULE = "devard-production-demo-key"
DB_RULE = "devard-production-demo-database"


def test_checkov_stages_only_pinned_declarative_policies(tmp_path):
    (tmp_path / "rules.yaml").write_bytes(CONFIG)
    (tmp_path / "input").mkdir()
    (tmp_path / "input/plugin.py").write_text("raise RuntimeError()")
    (tmp_path / "input/extra.json").write_text("{}")
    base = ["--volume", f"{tmp_path}/input:/input:ro,Z"]
    args = argv(base, JOB, tmp_path)
    directory = tmp_path / "devard-checks"
    mount = yaml.safe_load(CONFIG)["external-checks-dir"]
    assert f"{directory}:{mount}:ro,Z" in args
    assert f"{tmp_path}/selected:/input:ro,Z" in args
    digest, catalog = policies.catalog()
    assert digest == PROFILE["rules_sha256"]
    assert len(catalog) == 5
    assert {path.name for path in directory.iterdir()} == {rule + ".json" for rule in catalog}
    for path in directory.iterdir():
        rule = json.loads(path.read_bytes())
        assert rule["metadata"] == catalog[path.stem]
        assert builtin_checks()[path.stem] == rule["metadata"]["name"]
        assert path.stat().st_mode & 0o777 == 0o444


def test_checkov_bundle_tampering_is_rejected_before_staging(tmp_path, monkeypatch):
    (tmp_path / "rules.yaml").write_bytes(CONFIG)
    altered = tmp_path / "altered.yaml"
    altered.write_bytes(policies.BUNDLE.read_bytes() + b"\n")
    monkeypatch.setattr(policies, "BUNDLE", altered)
    with pytest.raises(ValueError, match="checkov_policy_bundle_mismatch"):
        policies.stage_policies(tmp_path)
    assert not (tmp_path / "devard-checks").exists()


def test_checkov_policy_severity_and_identity_bound_to_profile():
    rule = "CKV2_DEVARD_1"
    doc = {
        "check_type": "terraform",
        "summary": {
            "checkov_version": PROFILE["scanner_version"],
            "passed": 0,
            "failed": 1,
            "skipped": 0,
            "parsing_errors": 0,
        },
        "results": {
            "passed_checks": [],
            "skipped_checks": [],
            "failed_checks": [
                {
                    "file_abs_path": "/input/main.tf",
                    "check_id": rule,
                    "file_line_range": [1, 4],
                    "resource": "aws_db_instance.no_recovery",
                    "code_block": "synthetic-private-text",
                    "severity": "HIGH",
                }
            ],
        },
    }
    sources = {"main.tf": (FIXTURES / "main.tf").read_bytes()}
    safe = collect(JOB, json.dumps(doc).encode(), 1)
    assert b"synthetic-private-text" not in safe
    assert b"aws_db_instance.no_recovery" not in safe
    findings, coverage = parse_report(safe, "checkov", sources, PROFILE)
    assert coverage == "complete"
    assert findings[0]["severity"] == "high"
    assert findings[0]["metadata"]["severity_source"] == "Devard Checkov policy"
    with pytest.raises(ValueError):
        parse_report(safe, "checkov", sources, {**PROFILE, "rules_sha256": "0" * 64})
    forged = json.loads(safe)
    forged["rows"][0][-1] = "low"
    with pytest.raises(ValueError):
        parse_report(json.dumps(forged).encode(), "checkov", sources, PROFILE)


@pytest.mark.skipif(not shutil.which("checkov"), reason="needs Checkov CLI 3.2.531")
def test_checkov_native_graph_policies(tmp_path):
    (tmp_path / "rules.yaml").write_bytes(CONFIG)
    policies.stage_policies(tmp_path)
    config = yaml.safe_load(CONFIG)
    config["external-checks-dir"] = str(tmp_path / "devard-checks")
    config_path = tmp_path / "local.yaml"
    config_path.write_text(yaml.safe_dump(config))
    command = [
        "checkov",
        "--config-file",
        str(config_path),
        "--directory",
        str(FIXTURES),
        "-o",
        "json",
    ]
    result = subprocess.run(command, capture_output=True, cwd=tmp_path, timeout=90)
    assert result.returncode == 1
    docs = json.loads(result.stdout)
    for doc in docs:
        for category in ("passed_checks", "failed_checks", "skipped_checks"):
            for row in doc["results"][category]:
                path = Path(row["file_abs_path"]).relative_to(FIXTURES)
                row["file_abs_path"] = "/input/" + str(path)
    sources = {p.name: p.read_bytes() for p in FIXTURES.iterdir() if p.is_file()}
    safe = collect(JOB, json.dumps(docs).encode(), result.returncode)
    findings, coverage = parse_report(safe, "checkov", sources, PROFILE)
    assert coverage == "complete"
    # Every policy has passing and failing resources in the same manifest.
    assert sorted(
        (row["rule_id"], row["path"], row["start_line"])
        for row in findings
        if row["rule_id"].startswith("CKV2_DEVARD_")
    ) == [
        ("CKV2_DEVARD_1", "main.tf", 1),
        ("CKV2_DEVARD_2", "main.tf", 16),
        ("CKV2_DEVARD_2", "main.tf", 24),
        ("CKV2_DEVARD_3", "main.tf", 32),
        ("CKV2_DEVARD_4", "budgets.yaml", 1),
        ("CKV2_DEVARD_5", "strategies.yaml", 1),
    ]


GITLEAKS_CASES = {
    ".env.prod": "APPSEC_SECRET_KEY=local-demo-only-never-use-in-production\n",
    "deploy/production/values.yml": "  POSTGRES_PASSWORD: 'local-demo-only' # demo\r\n",
    "docker-compose.production.yaml": "  - APPSEC_SECRETS_HMAC_KEY=local-demo-only\n",
    "runtime.json": '{"POSTGRES_PASSWORD":"local-demo-only"}',
    "test/.env.prod": "POSTGRES_PASSWORD=local-demo-only",
    "sample.env": "POSTGRES_PASSWORD=local-demo-only",
    "deploy/prod/safe.yaml": (
        "APPSEC_SECRET_KEY: ${APPSEC_SECRET_KEY}\n"
        "# POSTGRES_PASSWORD: local-demo-only\n"
        "POSTGRES_PASSWORD: local-demo-only-suffix\n"
        "OTHER_POSTGRES_PASSWORD: local-demo-only\n"
    ),
}
EXPECTED = {
    (KEY_RULE, ".env.prod"),
    (KEY_RULE, "docker-compose.production.yaml"),
    (DB_RULE, "deploy/production/values.yml"),
    (DB_RULE, "runtime.json"),
}


def test_gitleaks_demo_rules_are_bounded_to_production_assignments():
    rules = tomllib.loads(gitleaks.RULES_PATH.read_text())["rules"]
    assert len(gitleaks.RULES) == len(rules)
    matched = set()
    for rule in rules:
        if rule["id"] not in {KEY_RULE, DB_RULE}:
            continue
        for path, content in GITLEAKS_CASES.items():
            if not re.search(rule["path"], path):
                continue
            if any(re.search(rx, path) for skip in rule["allowlists"] for rx in skip["paths"]):
                continue
            for match in re.finditer(rule["regex"], content):
                assert match.group(rule["secretGroup"]) in {
                    "local-demo-only",
                    "local-demo-only-never-use-in-production",
                }
                matched.add((rule["id"], path))
    assert matched == EXPECTED


@pytest.mark.skipif(not shutil.which("gitleaks"), reason="needs Gitleaks CLI 8.30.1")
def test_gitleaks_native_demo_defaults_remain_redacted(tmp_path):
    for name, contents in GITLEAKS_CASES.items():
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(contents)
    command = [
        "gitleaks",
        "dir",
        ".",
        "--config=" + str(gitleaks.RULES_PATH.resolve()),
        "--no-banner",
        "--report-format=json",
        "--report-path=-",
        "--gitleaks-ignore-path=/dev/null",
        "--ignore-gitleaks-allow",
        "--exit-code=10",
    ]
    result = subprocess.run(command, cwd=tmp_path, capture_output=True, timeout=30)
    assert result.returncode == 10
    key = "13" * 32
    key_id = hashlib.sha256(bytes.fromhex(key)).hexdigest()
    safe = gitleaks.redact(result.stdout, set(GITLEAKS_CASES), key, key_id, "8.30.1")
    assert b"local-demo-only" not in safe
    manifest = [{"path": path, "bytes": len(text)} for path, text in GITLEAKS_CASES.items()]
    findings, coverage = gitleaks.parse(safe, manifest, "8.30.1", key_id)
    assert coverage == "complete"
    assert {(row["rule_id"], row["path"]) for row in findings} == EXPECTED
    assert all(row["snippet"] == "[REDACTED]" for row in findings)
