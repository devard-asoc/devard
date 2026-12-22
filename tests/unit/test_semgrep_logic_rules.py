"""Inert syntax fixtures for every language advertised by the Devard rules."""

import os
import subprocess
from pathlib import Path

import pytest

from scanners.adapters.semgrep.languages import EXTENSIONS
from scanners.adapters.semgrep.parser import RULE_LANGUAGES, RULES, parse_with_coverage

ROOT = Path(__file__).resolve().parents[2]
POLICY = ROOT / "scanners/adapters/semgrep/rules.yaml"
FIXTURES = ROOT / "tests/scanners/semgrep"
DIRECTION = "appsec.review.source.direction-override"
GROUPS = [
    (FIXTURES, "logic.*", "appsec.logic.", "medium"),
    (FIXTURES.parent / "semgrep_review", "*.*", "appsec.review.", "high"),
]


def markers(directory, glob):
    sources, expected, controls = {}, [], set()
    for path in sorted(directory.glob(glob)):
        sources[path.name] = path.read_bytes()
        for line_number, line in enumerate(sources[path.name].decode().splitlines(), 1):
            comment = line.strip()
            if comment.startswith(("// ruleid:", "# ruleid:")):
                expected.append((path.name, line_number + 1, comment.split(":", 1)[1].strip()))
            elif comment.startswith(("// ok:", "# ok:")):
                controls.add(comment.split(":", 1)[1].strip())
    if directory.name == "semgrep_review":
        # Build the two actual overrides in memory. The repository never needs
        # to contain invisible control characters or misleading source text.
        for language, suffixes in EXTENSIONS.items():
            name = "direction" + suffixes[0]
            prefix = {
                "php": "<?php // ",
                "ruby": "# ",
                "bash": "# ",
                "python": "# ",
                "hcl": "# ",
                "dockerfile": "# ",
                "ocaml": "(* ",
                "lua": "-- ",
            }.get(language, "// ")
            end = " *)" if language == "ocaml" else ""
            values = ["\u202d", "\u202e", "\\u202e", "שלום", "مرحبا"]
            lines = [prefix + "sample " + value + end for value in values]
            if language == "php":
                lines[1:] = [line.replace("<?php ", "") for line in lines[1:]]
            if language == "go":
                lines.append("package sample")
            if language == "dockerfile":
                lines.append("FROM scratch")
            sources[name] = ("\n".join(lines) + "\n").encode()
            expected.extend((name, line, DIRECTION) for line in [1, 2])
            controls.add(DIRECTION)
    return sources, expected, controls


@pytest.mark.parametrize(("directory", "glob", "prefix", "level"), GROUPS)
def test_fixtures_cover_all_rules_and_declared_languages(directory, glob, prefix, level):
    sources, expected, controls = markers(directory, glob)
    rules = {rule for rule in RULES if rule.startswith(prefix)}
    suffixes = {suffix: name for name, suffixes in EXTENSIONS.items() for suffix in suffixes}
    assert rules and controls == rules
    assert {name for name, _, _ in expected} == set(sources)
    assert {(rule, suffixes[Path(name).suffix]) for name, _, rule in expected} == {
        (rule, language) for rule in rules for language in RULE_LANGUAGES[rule]
    }
    for rule in rules:
        message, severity, cwe = RULES[rule]
        assert message and severity == ("medium" if rule == DIRECTION else level) and cwe.startswith("CWE-")


@pytest.mark.parametrize(("directory", "glob", "prefix", "level"), GROUPS)
def test_semgrep_exact_matches_and_coverage(tmp_path, directory, glob, prefix, level):
    """Compare every match, so extra results on unmarked lines and duplicates fail too."""
    cli = os.environ.get("DEVARD_TEST_SEMGREP")
    if not cli:
        pytest.skip("Set DEVARD_TEST_SEMGREP to an installed offline Semgrep binary")
    sources, expected, _ = markers(directory, glob)
    folder = tmp_path / "input"
    folder.mkdir()
    (folder / ".semgrepignore").touch()
    for name, content in sources.items():
        (folder / name).write_bytes(content)
    executable = Path(cli).absolute()
    result = subprocess.run(
        [
            str(executable),
            "scan",
            "--oss-only",
            "--config",
            str(POLICY),
            "--metrics=off",
            "--disable-version-check",
            "--no-git-ignore",
            "--disable-nosem",
            "--max-target-bytes=0",
            "--jobs=1",
            "--timeout=30",
            "--json",
            ".",
        ],
        env={
            "HOME": str(tmp_path),
            "PATH": str(executable.parent) + os.pathsep + os.environ["PATH"],
        },
        cwd=folder,
        capture_output=True,
        check=True,
        timeout=90,
    )
    rows, coverage, counters = parse_with_coverage(result.stdout, sources, "1.145.0")
    assert coverage == "complete"
    assert counters["scanned_files"] == len(sources)
    actual = [
        (row["path"], row["start_line"], row["rule_id"])
        for row in rows
        if row["rule_id"].startswith(prefix)
    ]
    assert sorted(actual) == sorted(expected)
