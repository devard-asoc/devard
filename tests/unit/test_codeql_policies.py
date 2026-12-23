"""Offline policy receipts and opt-in CodeQL 2.27.5 checks on inert samples."""

import json
import os
import shutil
import subprocess
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace

import pytest
from core import codeql_ci

from services.codeql import policies
from services.codeql.runtime import ANALYZE

FIXTURES = Path(__file__).resolve().parents[1] / "scanners/codeql"
FILES = {"python": "fixture.py", "javascript": "fixture.js", "java": "Fixture.java"}


def test_packs_have_explicit_file_lists_and_executable_examples(tmp_path):
    languages = [*FILES, "go", "swift"]
    expected = policies.manifest(languages)
    assert set(expected) == set(policies.PACKS) == set(FILES)
    root = tmp_path / "packs"
    assert policies.stage(root, languages, {}) == expected
    for language, descriptor in expected.items():
        files = {p.name for p in (policies.ROOT / language).glob("*") if p.is_file()}
        assert files == {"qlpack.yml", *policies.PACKS[language]}
        cases = json.loads((FIXTURES / language / "expected.json").read_text())
        assert sorted(cases) == descriptor["rules"] and all(cases.values())
        for name in files:
            staged = root / language / name
            assert staged.read_bytes() == (policies.ROOT / language / name).read_bytes()
            assert staged.stat().st_mode & 0o222 == 0
    assert policies.environment(expected).startswith("DEVARD_POLICIES=java=")
    assert policies.stage(tmp_path / "old", languages, {"parser_version": "codeql-sarif-v2"}) == {}
    assert not (tmp_path / "old").exists()


def test_pack_is_bound_to_scheduled_bytes_and_rejects_extra_paths(monkeypatch, tmp_path):
    profile = codeql_ci.profile_for([{"path": "demo.ts"}])
    source = tmp_path / "source"
    shutil.copytree(policies.ROOT / "javascript", source / "javascript")
    monkeypatch.setattr(policies, "ROOT", source)
    (source / "javascript/extra.ql").write_text("ignored")
    root = tmp_path / "staged"
    policies.stage(root, ["javascript"], profile)
    assert not (root / "javascript/extra.ql").exists()
    (source / "javascript/AsyncCallbacks.qll").write_text("changed")
    with pytest.raises(ValueError, match="differs"):
        policies.stage(tmp_path / "other", ["javascript"], profile)
    assert not (tmp_path / "other").exists()


def test_analyzer_uses_only_the_selected_packs_and_preserves_the_standard_suite(tmp_path):
    # Exercise the actual POSIX shell function used by both executors without starting a build.
    function = (
        "analyze_language() {"
        + ANALYZE.split("analyze_language() {", 1)[1].split("\nfor language do", 1)[0]
    )
    path = tmp_path / "bundle/codeql/codeql"
    path.parent.mkdir(parents=True)
    path.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
    path.chmod(0o755)
    digest = policies.manifest(["python"])["python"]["sha256"]
    result = subprocess.run(
        ["sh", "-c", "set -eu\n" + function + "\nanalyze_language python\nanalyze_language go"],
        env={
            "CODEQL_SUITE": "security-and-quality",
            "DEVARD_POLICIES": "python=" + digest,
            "cli_ram": "3072",
        },
        cwd=tmp_path,
        capture_output=True,
        check=True,
        text=True,
    )
    args = result.stdout.splitlines()
    assert "codeql/python-queries:codeql-suites/python-security-and-quality.qls" in args
    assert "codeql/go-queries:codeql-suites/go-security-and-quality.qls" in args
    assert args.count("--sarif-run-property=devardPolicySha256=" + digest) == 1
    assert [a for a in args if "devard-policies" in a] == ["/tmp/devard-policies/python"]


@pytest.mark.parametrize("problem", ["digest", "missing", "unknown", "duplicate", "result"])
def test_clean_or_unlisted_results_require_complete_policy_evidence(problem):
    manifest = [{"path": "review.py"}]
    snapshot = SimpleNamespace(manifest=manifest)
    profile = codeql_ci.profile_for(manifest)
    pack = profile["devard_queries"]["python"]
    rules = [{"id": rule} for rule in pack["rules"]]
    run = {
        "automationDetails": {"id": "python/"},
        "invocations": [{"executionSuccessful": True}],
        "properties": {"devardPolicySha256": pack["sha256"]},
        "tool": {"driver": {"name": "CodeQL", "semanticVersion": "2.27.5", "rules": rules}},
        "results": [],
    }

    def parse():
        return codeql_ci.parse_report(
            json.dumps({"version": "2.1.0", "runs": [run]}), snapshot, profile
        )

    assert parse() == []
    if problem == "digest":
        run["properties"]["devardPolicySha256"] = "e" * 64
    elif problem == "missing":
        rules.pop()
    elif problem == "unknown":
        rules.append({"id": "py/devard/unknown"})
    elif problem == "duplicate":
        rules.append(rules[0])
    else:
        run["results"].append({"ruleId": "py/devard/unknown"})
    with pytest.raises(ValueError, match="policy evidence"):
        parse()


@pytest.mark.parametrize(
    ("language", "file"), [*FILES.items(), ("javascript", "fixture.ts")]
)
def test_real_combined_suite(language, file, tmp_path, monkeypatch):
    cli = os.environ.get("DEVARD_TEST_CODEQL")
    if not cli:
        pytest.skip("Set DEVARD_TEST_CODEQL to the official CodeQL 2.27.5 executable")
    cli = str(Path(cli).resolve())
    folder = FIXTURES / language
    expected = json.loads((folder / "expected.json").read_text())
    source, database = tmp_path / "source", tmp_path / "db"
    source.mkdir()
    shutil.copyfile(folder / FILES[language], source / file)
    if file.endswith(".ts"):
        # Reuse the JavaScript controls and exercise type-annotated array parameters too.
        sample = (source / file).read_text().rstrip() + "\n\n"
        (source / file).write_text(sample + (folder / "typed.ts").read_text())
        offset = sample.count("\n")
        expected["js/devard/async-array-predicate"].append(offset + 2)
        expected["js/devard/async-array-comparator"].append(offset + 6)
    snapshot = SimpleNamespace(manifest=[{"path": file}])
    profile = codeql_ci.profile_for(snapshot.manifest)
    packs = policies.stage(tmp_path / "policies", [language], profile)
    results = tmp_path / "report.sarif"
    for args in [
        [
            "create",
            str(database),
            "--language=" + language,
            "--build-mode=none",
            "--source-root=" + str(source),
        ],
        [
            "analyze",
            str(database),
            f"codeql/{language}-queries:codeql-suites/{language}-security-and-quality.qls",
            str(tmp_path / "policies" / language),
            "--format=sarif-latest",
            "--sarif-category=" + language,
            "--output=" + str(results),
            "--sarif-run-property=devardPolicySha256=" + packs[language]["sha256"],
        ],
    ]:
        subprocess.run(
            [cli, "database", *args, "--ram=3072", "--threads=2"],
            cwd=tmp_path,
            check=True,
            capture_output=True,
            timeout=600,
        )
    monkeypatch.setattr(
        codeql_ci.execution, "sources_for", lambda *_: {file: (source / file).read_bytes()}
    )
    rows = codeql_ci.parse_report(results.read_bytes(), snapshot, profile)
    seen = defaultdict(list)
    for row in rows:
        if "/devard/" not in row["rule_id"]:
            continue
        assert row["path"] == file and row["snippet"]
        assert row["severity"] in {"info", "high"}
        rating = row["metadata"]["sast"]
        assert rating["policy"] == "code-security-v1"
        assert row["original_severity"] == rating["problem_severity"]
        if row["severity"] == "high":
            assert rating["source"] == "security-score" and rating["security_score"] == 7.5
        else:
            assert rating["source"] == "quality-tags" and "security_score" not in rating
        seen[row["rule_id"]].append(row["start_line"])
    assert {key: sorted(lines) for key, lines in seen.items()} == expected
